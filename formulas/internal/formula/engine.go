package formula

import (
	"container/list"
	"context"
	"sync"

	"cel.dev/cel-go/common/types"
)

// maxKept is how many made formulas are kept: 35 KiB each at most, so 70 MiB of the program's 200.
const maxKept = 2048

// Engine checks and runs formulas of some views. It keeps the last ones that it ran, by view and
// text; of an input it keeps nothing.
type Engine struct {
	Views map[string]*View

	mu   sync.Mutex
	kept map[key]*list.Element
	// the last used first
	order list.List
}

type key struct {
	view *View
	text string
}

type entry struct {
	key
	*made
}

func NewEngine(views map[string]*View) *Engine {
	return &Engine{Views: views, kept: map[key]*list.Element{}}
}

// Check says what a formula is like, if it can be stored. It runs nothing, and keeps nothing: who
// sends many to be checked takes the place of none that runs.
func (e *Engine) Check(v *View, text string) (Measured, *Failed) {
	m, failed := e.look(v, text)
	if failed != nil {
		return Measured{}, failed
	}
	return m.measured, nil
}

// Evaluate runs a formula, after the same checks as Check, within its own time and that of ctx.
func (e *Engine) Evaluate(ctx context.Context, v *View, text string, input Input) (bool, *Failed) {
	return evaluate(ctx, e.get, v, text, input)
}

// Try is Evaluate for a formula that may never be asked again: like Check, it keeps nothing.
func (e *Engine) Try(ctx context.Context, v *View, text string, input Input) (bool, *Failed) {
	return evaluate(ctx, e.look, v, text, input)
}

func evaluate(ctx context.Context, get func(*View, string) (*made, *Failed), v *View, text string, input Input) (bool, *Failed) {
	ctx, cancel := context.WithTimeout(ctx, Within)
	defer cancel()
	m, failed := get(v, text)
	if failed != nil {
		return false, failed
	}
	if ctx.Err() != nil {
		return false, &Failed{Reason: TooSlow}
	}
	value, failed := m.run(ctx, input)
	if failed != nil {
		return false, failed
	}
	// cel-go looks at the time in loops alone: an answer after it is none.
	if ctx.Err() != nil {
		return false, &Failed{Reason: TooSlow}
	}
	return value == types.True, nil
}

// known gives a formula that is kept, or nil. One that is used is dropped after the others.
func (e *Engine) known(k key, used bool) *made {
	e.mu.Lock()
	defer e.mu.Unlock()
	at := e.kept[k]
	if at == nil {
		return nil
	}
	if used {
		e.order.MoveToFront(at)
	}
	return at.Value.(entry).made
}

// look gives a formula, and leaves those that are kept as they are.
func (e *Engine) look(v *View, text string) (*made, *Failed) {
	if m := e.known(key{v, text}, false); m != nil {
		return m, nil
	}
	return v.make(text)
}

// get gives a formula to run, and keeps it.
func (e *Engine) get(v *View, text string) (*made, *Failed) {
	k := key{v, text}
	if m := e.known(k, true); m != nil {
		return m, nil
	}
	m, failed := v.make(text)
	if failed != nil {
		return nil, failed
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.kept[k] == nil {
		e.kept[k] = e.order.PushFront(entry{k, m})
	}
	if e.order.Len() > maxKept {
		delete(e.kept, e.order.Remove(e.order.Back()).(entry).key)
	}
	return m, nil
}
