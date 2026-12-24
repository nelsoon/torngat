package formula

import (
	"container/list"
	"context"
	"sync"

	"cel.dev/cel-go/common/types"
)

// maxKept is how many made formulas are kept, about 2 KiB each.
const maxKept = 4096

// Engine checks and runs formulas of some views. It keeps the last ones that it made, by view and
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

// Check says what a formula is like, if it can be kept. It runs nothing.
func (e *Engine) Check(v *View, text string) (Measured, *Failed) {
	m, failed := e.get(v, text)
	if failed != nil {
		return Measured{}, failed
	}
	return m.measured, nil
}

// Evaluate runs a formula, after the same checks as Check, within its own time and that of ctx.
func (e *Engine) Evaluate(ctx context.Context, v *View, text string, input Input) (bool, *Failed) {
	ctx, cancel := context.WithTimeout(ctx, Within)
	defer cancel()
	m, failed := e.get(v, text)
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

func (e *Engine) get(v *View, text string) (*made, *Failed) {
	k := key{v, text}
	e.mu.Lock()
	if at := e.kept[k]; at != nil {
		e.order.MoveToFront(at)
		e.mu.Unlock()
		return at.Value.(entry).made, nil
	}
	e.mu.Unlock()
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
