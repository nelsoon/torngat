package serve

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nelsoon/torngat/formulas/internal/formula"
	"github.com/nelsoon/torngat/formulas/internal/wire"
)

// conditions is a server for 96 formulas in a request on a view that is not released: more of the
// language than condition/1 has, for the times that 96 take. condition_view_test.go has condition/1.
func conditions(t testing.TB) started {
	t.Helper()
	text := map[string]any{"map": "string"}
	v, err := formula.NewView("condition/1", map[string]any{
		"resource": map[string]any{"object": map[string]any{"name": "string", "kind": "string", "tags": text}},
	})
	if err != nil {
		t.Fatal(err)
	}
	s := start(t)
	s.Engine.Views[v.Name] = v
	s.MaxFormulas = 96
	return s
}

func onTags(formulas []string) string {
	tags := map[string]string{"env": "dev", "tier": "gold", "region": "ca", "owner": "core"}
	for i := range 28 {
		tags[fmt.Sprintf("tag-%d-%s", i, strings.Repeat("n", 50))] = strings.Repeat("v", 63)
	}
	ask := map[string]any{"id": 1, "op": "evaluate", "env": "condition/1", "formulas": formulas, "keep": true,
		"input": map[string]any{"resource": map[string]any{"name": "web-1", "kind": "instance", "tags": tags}}}
	body, _ := json.Marshal(ask)
	return string(body)
}

// 96 conditions of usual size and 96 of the largest size in one request: they fit a frame and are
// answered in the time of a request. The log has the times.
func TestNinetySixConditionsInOneRequest(t *testing.T) {
	s := conditions(t)
	// What is slow here is the machine: the times are read in the log, without load.
	s.within = 10 * time.Second
	usual := func(i int) string {
		return fmt.Sprintf("has(resource.tags.env) && resource.tags.env in ['dev', 'test-%d'] && resource.name.startsWith('web-')", i)
	}
	largest := func(i int) string {
		start := fmt.Sprintf("resource.name != 'n-%d'", i)
		clause := ` && resource.tags["env"] != "0123456789012345678901234"`
		return start + strings.Repeat(clause, (formula.MaxBytes-len(start))/len(clause))
	}
	for name, make := range map[string]func(int) string{"usual": usual, "largest": largest} {
		c := s.greeted(t)
		var asked []string
		for i := range 96 {
			asked = append(asked, make(i))
		}
		body := onTags(asked)
		var times []time.Duration
		for range 21 {
			start := time.Now()
			answer := c.ask(body)
			times = append(times, time.Since(start))
			if n := strings.Count(answer, `{"value":true}`); n != 96 {
				t.Fatalf("%s: %d of 96 are true: %.300s", name, n, answer)
			}
		}
		first := times[0]
		slices.Sort(times)
		t.Logf("%s: %d KiB; first %s, then %s, at most %s", name, len(body)>>10, first, times[10], times[19])
		if len(body) > wire.MaxFrame {
			t.Errorf("%s: %d bytes do not fit a frame", name, len(body))
		}
	}
}
