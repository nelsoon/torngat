package formula

import (
	"slices"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/ast"
	"cel.dev/cel-go/common/env"
	"cel.dev/cel-go/common/types"
)

const (
	// MaxBytes is the longest formula: MAX_EXPRESSION_LEN of api/src/custom_constraint.rs.
	MaxBytes = 1024
	// MaxDepth and MaxNodes bound a formula once parsed, with what all() and exists() turn into.
	MaxDepth = 32
	MaxNodes = 256
	// maxRecursion is the parser's own bound. The API's scan lets 24 brackets through.
	maxRecursion = 32
)

// functions is the allowed part of the language in constraints: each function with its overloads. A
// function whose price cel-go does not count is not here (conversions, format), nor one that runs a
// language of its own (matches).
var functions = map[string][]string{
	"_&&_":                nil,
	"_||_":                nil,
	"!_":                  nil,
	"_?_:_":               nil,
	"_==_":                nil,
	"_!=_":                nil,
	"@not_strictly_false": nil, // in what all() and exists() turn into
	"_<_":                 {"less_bool", "less_int64", "less_string"},
	"_<=_":                {"less_equals_bool", "less_equals_int64", "less_equals_string"},
	"_>_":                 {"greater_bool", "greater_int64", "greater_string"},
	"_>=_":                {"greater_equals_bool", "greater_equals_int64", "greater_equals_string"},
	"_+_":                 {"add_int64", "add_string"},
	"_-_":                 {"subtract_int64"},
	"_*_":                 {"multiply_int64"},
	"_/_":                 {"divide_int64"},
	"_%_":                 {"modulo_int64"},
	"-_":                  {"negate_int64"},
	"_[_]":                {"index_list", "index_map"},
	"@in":                 {"in_list", "in_map"},
	"size":                {"size_string", "size_list", "size_map", "string_size", "list_size", "map_size"},
	"contains":            nil,
	"startsWith":          nil,
	"endsWith":            nil,
}

// language is the allowed part of CEL on a view.
type language struct {
	macros    []string
	functions map[string][]string
	// whether a list has only constants that the formula writes
	constants bool
}

var ofLimits = language{macros: []string{"all", "exists", "has"}, functions: functions}

// ofConditions is a list of its own and not that of the constraints with more in it: what can do nothing
// with tags of exact values and a time is not in it, as a part can be added later and never taken
// away. cel-go counts 1 for timestamp() and for the order of two times. That is right for the order;
// for timestamp() it is as long as its text is short, so it takes only a text that is a time (isTime).
var ofConditions = language{
	macros: []string{"has"},
	functions: map[string][]string{
		"_&&_":      nil,
		"_||_":      nil,
		"!_":        nil,
		"_?_:_":     nil,
		"_==_":      nil,
		"_!=_":      nil,
		"_<_":       {"less_timestamp"},
		"_<=_":      {"less_equals_timestamp"},
		"_>_":       {"greater_timestamp"},
		"_>=_":      {"greater_equals_timestamp"},
		"_[_]":      {"index_map"},
		"@in":       {"in_list", "in_map"},
		"timestamp": {"string_to_timestamp"},
	},
	constants: true,
}

// options is the environment without the names of a view.
func (l language) options() []cel.EnvOption {
	allowed := env.NewLibrarySubset().AddIncludedMacros(l.macros...)
	for name, overloads := range l.functions {
		f := &env.Function{Name: name}
		for _, id := range overloads {
			f.Overloads = append(f.Overloads, &env.Overload{ID: id})
		}
		allowed.AddIncludedFunctions(f)
	}
	return []cel.EnvOption{
		cel.StdLib(cel.StdLibSubset(allowed)),
		cel.CustomTypeAdapter(types.DefaultTypeAdapter),
		cel.ASTValidators(cel.ValidateHomogeneousAggregateLiterals()),
		cel.ParserExpressionSizeLimit(MaxBytes),
		cel.ParserRecursionLimit(maxRecursion),
		cel.ParserErrorRecoveryLimit(1),
		cel.ExpressionNodeLimit(2 * MaxNodes),
	}
}

// walk goes through a parsed formula before its types are checked, so that no other part of the
// language gets further.
type walk struct {
	view         *View
	info         *ast.SourceInfo
	depth, nodes int
	// the fields that it reads
	names map[string]bool
	// the names that the loop around makes; nil outside of one
	loop []string
	// the tags that it names: each key with its values
	tags map[string]map[string]bool
	// where the tags of the view are used in one of the forms of exact
	used map[int64]bool
}

func (w *walk) fail(e ast.Expr, why Reason) *Failed {
	return &Failed{Reason: why, At: at(w.info, e.ID())}
}

func (w *walk) bounds(e ast.Expr) *Failed {
	if w.depth > MaxDepth || w.nodes > MaxNodes {
		return w.fail(e, TooComplex)
	}
	return nil
}

func (w *walk) all(depth int, of ...ast.Expr) *Failed {
	for _, e := range of {
		if f := w.one(e, depth); f != nil {
			return f
		}
	}
	return nil
}

func (w *walk) one(e ast.Expr, depth int) *Failed {
	w.nodes++
	w.depth = max(w.depth, depth)
	if f := w.bounds(e); f != nil {
		return f
	}
	switch e.Kind() {
	case ast.LiteralKind:
		switch e.AsLiteral().Type() {
		case types.IntType, types.StringType, types.BoolType:
			return nil
		}
	case ast.IdentKind:
		if name := e.AsIdent(); w.view.fields[name] != nil {
			if w.isWholeTags(e, w.view.fields[name]) {
				return w.fail(e, NotAllowed)
			}
			w.names[name] = true
		} else if !slices.Contains(w.loop, name) {
			return w.fail(e, UnknownName)
		}
		return nil
	case ast.SelectKind:
		// A field goes by its whole name alone. An object that is used in another way than for one
		// of its fields is read whole, and so named.
		if k, name, parts := w.field(e); k != nil {
			if w.isWholeTags(e, k) {
				return w.fail(e, NotAllowed)
			}
			w.names[name] = true
			w.nodes += parts - 1
			w.depth = max(w.depth, depth+parts-1)
			return w.bounds(e)
		}
		s := e.AsSelect()
		if s.IsTestOnly() {
			w.exact(s.Operand(), s.FieldName())
		}
		// The check of types says it of another object. This one is not to be read whole.
		if k, _, _ := w.field(s.Operand()); k != nil && k.fields != nil && k.holds(isTags) {
			return w.fail(e, UnknownName)
		}
		return w.one(s.Operand(), depth+1)
	case ast.CallKind:
		c := e.AsCall()
		if _, ok := w.view.language.functions[c.FunctionName()]; !ok {
			return w.fail(e, NotAllowed)
		}
		switch args := c.Args(); c.FunctionName() {
		case "_==_", "_!=_":
			w.compared(args[0], args[1])
			w.compared(args[1], args[0])
		case "@in":
			if key, ok := text(args[0]); ok {
				w.exact(args[1], key)
			} else if args[1].Kind() == ast.ListKind {
				w.compared(args[0], args[1].AsList().Elements()...)
			}
		case "timestamp":
			if c.IsMemberFunction() || len(args) != 1 || !isTime(args[0]) {
				return w.fail(e, NotAllowed)
			}
		}
		if c.IsMemberFunction() {
			if f := w.one(c.Target(), depth+1); f != nil {
				return f
			}
		}
		return w.all(depth+1, c.Args()...)
	case ast.ListKind:
		elements := e.AsList().Elements()
		for _, e := range elements {
			if w.view.language.constants && e.Kind() != ast.LiteralKind {
				return w.fail(e, NotAllowed)
			}
		}
		return w.all(depth+1, elements...)
	case ast.ComprehensionKind:
		return w.comprehension(e, depth+1)
	}
	// A constant of another type, or a map or an object that the formula makes.
	return w.fail(e, NotAllowed)
}

// Tags are used in these forms alone, k and v being texts that the formula writes:
//
//	has(tags.k)   'k' in tags   tags.k == 'v'   tags.k != 'v'   tags.k in ['v', ...]
//
// with tags['k'] for tags.k too, as a key can have a hyphen. So all that a formula asks of them is
// known when it is saved, by names that then stand for the tags of that day: one that is deleted and
// made again is another. Any other use, also of an object that has them in it, is refused.

// isWholeTags tells whether e, a field, has the tags in it and is in none of these forms.
func (w *walk) isWholeTags(e ast.Expr, k *kind) bool {
	return k.holds(isTags) && !w.used[e.ID()]
}

// exact notes that a formula asks for a key, if e is the tags.
func (w *walk) exact(e ast.Expr, key string, values ...string) {
	if k, _, _ := w.field(e); k == nil || !k.tags {
		return
	}
	w.used[e.ID()] = true
	if w.tags[key] == nil {
		w.tags[key] = map[string]bool{}
	}
	for _, v := range values {
		w.tags[key][v] = true
	}
}

// compared notes what e is compared with, if it is a tag and they are texts.
func (w *walk) compared(e ast.Expr, with ...ast.Expr) {
	values := make([]string, len(with))
	for i, v := range with {
		var ok bool
		if values[i], ok = text(v); !ok {
			return
		}
	}
	switch e.Kind() {
	case ast.SelectKind:
		if s := e.AsSelect(); !s.IsTestOnly() {
			w.exact(s.Operand(), s.FieldName(), values...)
		}
	case ast.CallKind:
		if c := e.AsCall(); c.FunctionName() == "_[_]" {
			if key, ok := text(c.Args()[1]); ok {
				w.exact(c.Args()[0], key, values...)
			}
		}
	}
}

// text is a text that the formula writes.
func text(e ast.Expr) (string, bool) {
	if e.Kind() != ast.LiteralKind {
		return "", false
	}
	s, ok := e.AsLiteral().(types.String)
	return string(s), ok
}

func isTime(e ast.Expr) bool {
	s, ok := text(e)
	if ok {
		_, ok = instant(s)
	}
	return ok
}

// comprehension is what all() and exists() turn into. A loop in a loop is refused, and so is one
// whose name hides a name of the view.
func (w *walk) comprehension(e ast.Expr, depth int) *Failed {
	c := e.AsComprehension()
	if w.loop != nil || c.HasIterVar2() || w.view.fields[c.IterVar()] != nil {
		return w.fail(e, NotAllowed)
	}
	if f := w.all(depth, c.IterRange(), c.AccuInit()); f != nil {
		return f
	}
	w.loop = []string{c.IterVar(), c.AccuVar()}
	defer func() { w.loop = nil }()
	return w.all(depth, c.LoopCondition(), c.LoopStep(), c.Result())
}

// field gives the field of the view that an expression is, by its name and its count of parts, or
// nil.
func (w *walk) field(e ast.Expr) (*kind, string, int) {
	switch e.Kind() {
	case ast.IdentKind:
		return w.view.fields[e.AsIdent()], e.AsIdent(), 1
	case ast.SelectKind:
		s := e.AsSelect()
		if k, name, parts := w.field(s.Operand()); k != nil {
			return k.fields[s.FieldName()], name + "." + s.FieldName(), parts + 1
		}
	}
	return nil, "", 0
}

// typed looks at the types that the check gave: each is one of a view's, and what is compared as
// equal has no object in it: one that gets another field in a later release would be equal to others
// than before. has() is for the keys of a map alone: a field of an object is always there, also when
// it is not set.
func typed(e ast.Expr, a *ast.AST) *Failed {
	var failed *Failed
	refuse := func(e ast.Expr) {
		if failed == nil {
			failed = &Failed{Reason: NotAllowed, At: at(a.SourceInfo(), e.ID())}
		}
	}
	ast.PreOrderVisit(e, ast.NewExprVisitor(func(e ast.Expr) {
		empty := e.Kind() == ast.ListKind && e.AsList().Size() == 0
		if e.Kind() != ast.UnspecifiedExprKind && !empty && !known(a.GetType(e.ID())) {
			refuse(e)
		}
		switch e.Kind() {
		case ast.SelectKind:
			s := e.AsSelect()
			if s.IsTestOnly() && a.GetType(s.Operand().ID()).Kind() == types.StructKind {
				refuse(e)
			}
		case ast.CallKind:
			switch c := e.AsCall(); c.FunctionName() {
			case "_==_", "_!=_", "@in":
				for _, arg := range c.Args() {
					if holdsObject(a.GetType(arg.ID())) {
						refuse(e)
					}
				}
			}
		}
	}))
	return failed
}

func known(t *types.Type) bool {
	switch t.Kind() {
	case types.BoolKind, types.IntKind, types.StringKind, types.TimestampKind, types.StructKind:
		return true
	case types.ListKind, types.MapKind:
		return !slices.ContainsFunc(t.Parameters(), func(p *types.Type) bool { return !known(p) })
	}
	return false
}

func holdsObject(t *types.Type) bool {
	return t.Kind() == types.StructKind || slices.ContainsFunc(t.Parameters(), holdsObject)
}
