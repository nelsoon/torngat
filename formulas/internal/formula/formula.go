package formula

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common"
	"cel.dev/cel-go/common/ast"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"cel.dev/cel-go/interpreter"
	"cel.dev/cel-go/parser/gen"
	"github.com/antlr4-go/antlr/v4"
)

const (
	// CostLimit is the most that one run may cost, in cel-go's units.
	CostLimit = 100_000
	// Within is the most time that one formula has.
	Within = 50 * time.Millisecond
)

// Implementation is what formulas are checked and run with. A test compares it with go.mod.
const Implementation = "cel-go 0.33.5"

// Reason is why a formula has no answer: the protocol's closed list.
type Reason string

const (
	Syntax      Reason = "syntax"
	UnknownName Reason = "unknown_name"
	Type        Reason = "type"
	NotAllowed  Reason = "not_allowed"
	TooComplex  Reason = "too_complex"
	MissingKey  Reason = "missing_key"
	Arithmetic  Reason = "arithmetic"
	TooSlow     Reason = "too_slow"
	Other       Reason = "other"
)

// Failed is a formula without an answer.
type Failed struct {
	Reason Reason `json:"failed"`
	// At is where in the formula, in characters from its start, when it is known.
	At *int32 `json:"at,omitempty"`
}

// Measured is what a formula that can be kept is like.
type Measured struct {
	// Names are the fields that it reads.
	Names []string `json:"names"`
	// Tags are the tags that it names; nil, and not in the answer, on a view without.
	Tags  []NamedTag `json:"tags,omitzero"`
	Depth int        `json:"depth"`
	Nodes int        `json:"nodes"`
}

// NamedTag is the key of a tag that a formula names, with the values that it compares it with.
type NamedTag struct {
	Key    string   `json:"key"`
	Values []string `json:"values"`
}

// made is a checked formula, ready to run.
type made struct {
	program  cel.Program
	info     *ast.SourceInfo
	measured Measured
}

// make does all that is done to a formula before it runs.
func (v *View) make(text string) (*made, *Failed) {
	return v.makeOf(text, cel.BoolType)
}

// makeOf is make for a formula that gives a value of the type t; nil is any type.
func (v *View) makeOf(text string, t *cel.Type) (*made, *Failed) {
	if len(text) > MaxBytes {
		return nil, &Failed{Reason: TooComplex}
	}
	if strings.ContainsFunc(text, control) || !utf8.ValidString(text) {
		return nil, &Failed{Reason: Syntax}
	}
	parsed, issues := v.env.Parse(text)
	if issues.Err() != nil {
		return nil, refused(text, issues, Syntax)
	}
	if i := quotedName(text); i >= 0 {
		return nil, &Failed{Reason: NotAllowed, At: &i}
	}
	tree := parsed.NativeRep()
	w := walk{view: v, info: tree.SourceInfo(), names: map[string]bool{},
		tags: map[string]map[string]bool{}, used: map[int64]bool{}}
	if f := w.one(tree.Expr(), 1); f != nil {
		return nil, f
	}
	checked, issues := v.env.Check(parsed)
	if issues.Err() != nil {
		return nil, refused(text, issues, Type)
	}
	tree = checked.NativeRep()
	if f := typed(tree.Expr(), tree); f != nil {
		return nil, f
	}
	if t != nil && !checked.OutputType().IsExactType(t) {
		return nil, &Failed{Reason: Type}
	}
	// Never OptTrackState nor OptExhaustiveEval, with which cel-go did not always hold the limit.
	program, err := v.env.Program(checked, cel.CostLimit(CostLimit), cel.InterruptCheckFrequency(1))
	if err != nil {
		return nil, &Failed{Reason: Other}
	}
	measured := Measured{Names: sorted(w.names), Depth: w.depth, Nodes: w.nodes}
	if v.tagged {
		measured.Tags = []NamedTag{}
		for _, key := range sorted(w.tags) {
			measured.Tags = append(measured.Tags, NamedTag{key, sorted(w.tags[key])})
		}
	}
	return &made{program, tree.SourceInfo(), measured}, nil
}

// sorted is never nil, which would be null in the answer.
func sorted[T any](names map[string]T) []string {
	all := slices.AppendSeq([]string{}, maps.Keys(names))
	slices.Sort(all)
	return all
}

func control(r rune) bool { return unicode.IsControl(r) && r != '\n' && r != '\t' }

// run runs the formula on an input of its view.
func (m *made) run(ctx context.Context, input Input) (ref.Val, *Failed) {
	out, _, err := m.program.ContextEval(ctx, map[string]any(input))
	if err == nil {
		return out, nil
	}
	failed := &Failed{Reason: Other}
	var stopped interpreter.EvalCancelledError
	switch cancelled := errors.As(err, &stopped); {
	case cancelled && stopped.Cause == interpreter.CostLimitExceeded:
		failed.Reason = TooComplex
		return nil, failed
	case cancelled, ctx.Err() != nil:
		failed.Reason = TooSlow
		return nil, failed
	}
	var e *types.Err
	if errors.As(err, &e) {
		failed.At = at(m.info, e.NodeID())
	}
	switch text := err.Error(); {
	case strings.HasPrefix(text, "no such key"):
		failed.Reason = MissingKey
	case strings.HasPrefix(text, "integer overflow"), strings.HasPrefix(text, "division by zero"),
		strings.HasPrefix(text, "modulus by zero"):
		failed.Reason = Arithmetic
	}
	return nil, failed
}

// quotedName gives the place of a name in backticks in a formula that was parsed, or -1. cel-go's
// environment always lets the parser take them, and its tree does not tell them from other names.
func quotedName(text string) int32 {
	if !strings.Contains(text, "`") {
		return -1
	}
	lexer := gen.NewCELLexer(antlr.NewInputStream(text))
	lexer.RemoveErrorListeners()
	for {
		switch t := lexer.NextToken(); t.GetTokenType() {
		case antlr.TokenEOF:
			return -1
		case gen.CELLexerESC_IDENTIFIER:
			return int32(t.GetStart())
		}
	}
}

// refused gives the reason of the first error of the parser or of the check of types. cel-go tells
// its errors apart by their texts alone; one that is not known here is for `otherwise`.
func refused(text string, issues *cel.Issues, otherwise Reason) *Failed {
	first := issues.Errors()[0]
	failed := &Failed{Reason: otherwise}
	for _, known := range []struct {
		start  string
		reason Reason
	}{
		{"undefined field", UnknownName},
		{"expression recursion limit exceeded", TooComplex},
		{"max recursion depth exceeded", TooComplex},
		{"expression node count exceeds limit", TooComplex},
		{"expression count exceeds limit", TooComplex},
		{"unsupported syntax", NotAllowed},
	} {
		if strings.HasPrefix(first.Message, known.start) {
			failed.Reason = known.reason
		}
	}
	offset, ok := common.NewTextSource(text).LocationOffset(first.Location)
	if ok && offset >= 0 && int(offset) <= utf8.RuneCountInString(text) {
		failed.At = &offset
	}
	return failed
}

func at(info *ast.SourceInfo, id int64) *int32 {
	if r, ok := info.GetOffsetRange(id); ok && r.Start >= 0 {
		return &r.Start
	}
	return nil
}
