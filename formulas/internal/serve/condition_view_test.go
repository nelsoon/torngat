package serve

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/nelsoon/torngat/formulas"
	"github.com/nelsoon/torngat/formulas/internal/formula"
	"github.com/nelsoon/torngat/formulas/internal/wire"
)

// asConditions is a server as the program is for conditions: condition/1 and 96 formulas in a request.
func asConditions(t testing.TB) started {
	t.Helper()
	dir, err := formulas.Conditions()
	if err != nil {
		t.Fatal(err)
	}
	views, err := formula.LoadViews(dir)
	if err != nil {
		t.Fatal(err)
	}
	s := start(t)
	s.Engine.Views = views
	s.MaxFormulas = wire.MaxConditions
	return s
}

// The messages on conditions, byte for byte: crates/formula-client has the other side's.
func TestTheProtocolOfConditionsKnownAnswers(t *testing.T) {
	c := asConditions(t).connect(t)
	const input = `{"resource":{"tags":{"cost-center":"r-12","env":"prod"}},"request":{"time":"2027-03-01T00:00:00.5Z"}}`
	for _, turn := range [][2]string{
		{`{"protocol":1,"views":["condition/1"],"implementation":"torngat 0.1.0"}`, `{"protocol":1,"views":["condition/1"],"implementation":"cel-go 0.0.0"}`},
		{
			`{"id":1,"op":"check","env":"condition/1","formulas":["resource.tags.env in ['prod','dev'] && has(resource.tags.team)","request.time < timestamp('2027-06-30T00:00:00Z')","resource.tags.env.size() == 4","request.time < timestamp('soon')"]}`,
			`{"id":1,"results":[{"names":["resource.tags"],"tags":[{"key":"env","values":["dev","prod"]},{"key":"team","values":[]}],"depth":5,"nodes":11},` +
				`{"names":["request.time"],"tags":[],"depth":3,"nodes":5},{"failed":"not_allowed","at":22},{"failed":"not_allowed","at":24}]}`,
		},
		{
			`{"id":2,"op":"evaluate","env":"condition/1","formulas":["resource.tags['cost-center'] == 'r-12'","resource.tags.env == 'dev'","resource.tags.team == 'core'","request.time > timestamp('2027-03-01T00:00:00Z')"],"keep":true,"input":` + input + `}`,
			`{"id":2,"results":[{"value":true},{"value":false},{"failed":"missing_key","at":13},{"value":true}]}`,
		},
		// Not a time, in one field.
		{
			`{"id":3,"op":"evaluate","env":"condition/1","formulas":["true"],"keep":true,"input":` + strings.Replace(input, "03-01", "02-30", 1) + `}`,
			`{"id":3,"results":[{"failed":"other"}]}`,
		},
	} {
		if answer := c.ask(turn[0]); answer != turn[1] {
			t.Errorf("%s\nanswers %s\nnot     %s", turn[0], answer, turn[1])
		}
	}
}

// 96 formulas on conditions are answered, and 97 are not in the protocol; so are 8 and 9 on limits.
func TestARequestHasSoManyFormulas(t *testing.T) {
	for _, c := range []struct {
		server started
		env    string
		most   int
	}{{start(t), "limit/instance/1", 8}, {asConditions(t), "condition/1", 96}} {
		ask := func(n int) string {
			return fmt.Sprintf(`{"id":1,"op":"check","env":"%s","formulas":["true"%s]}`, c.env, strings.Repeat(`,"true"`, n-1))
		}
		on := c.server.greeted(t)
		if n := strings.Count(on.ask(ask(c.most)), `"nodes"`); n != c.most {
			t.Errorf("%s: %d of %d have an answer", c.env, n, c.most)
		}
		on.send(ask(c.most + 1))
		if answer, err := on.next(); !errors.Is(err, io.EOF) {
			t.Errorf("%s: one more is answered: %q, %v", c.env, answer, err)
		}
	}
}

// 96 of the longest conditions, with as many tags or times as a formula can have, and what is said of
// them: they fit a frame and are answered in the time of a request. The log has the times. A check
// answers with the values, each quote in them as two bytes again beside what is around them: 96 of
// those would pass a frame, so the client has at most `checked` in one check.
func TestTheLargestRequestsOnConditions(t *testing.T) {
	s := asConditions(t)
	// What is slow here is the machine: the times are read in the log, without load.
	s.within = 10 * time.Second
	c := s.greeted(t)
	fill := func(clause string, nodes int) string {
		return strings.Repeat(clause+"&&", min((formula.MaxBytes-8)/(len(clause)+2), (formula.MaxNodes-1)/nodes)) + "true"
	}
	var values []string
	for i := range 160 {
		values = append(values, fmt.Sprintf("'%c%c'", 'a'+i/26, 'a'+i%26))
	}
	const input = `{"resource":{"tags":{"a":"zz"}},"request":{"time":"2027-03-01T00:00:00.123456789Z"}}`
	// MAX_CONDITIONS_CHECKED of crates/formula-client.
	const checked = 32
	for name, text := range map[string]string{
		"times":  fill("request.time!=timestamp('2027-03-01T05:30:00.123456788+05:30')", 6),
		"tags":   fill("resource.tags.a!='c'", 6),
		"values": "!(resource.tags.a in[" + strings.Join(values, ",") + "])",
		"html":   "resource.tags.a!='" + strings.Repeat("<>&", 333) + "'",
		"quotes": "resource.tags.a!='" + strings.Repeat(`"`, 1000) + "'",
	} {
		var asked []string
		for i := range wire.MaxConditions {
			// A text of its own each: none is kept already.
			asked = append(asked, fmt.Sprintf("%s//%02d", text, i))
		}
		for op, with := range map[string]string{"check": "", "evaluate": `,"keep":true,"input":` + input} {
			asked := asked
			if op == "check" && name == "quotes" {
				asked = asked[:checked]
			}
			texts := string(asJSON(asked))
			body := fmt.Sprintf(`{"id":1,"op":"%s","env":"condition/1","formulas":%s%s}`, op, texts, with)
			start := time.Now()
			answer := c.ask(body)
			t.Logf("%-6s %-8s %3d KiB asked, %3d KiB answered in %s", name, op, len(body)>>10, len(answer)>>10, time.Since(start))
			if n := strings.Count(answer, `"nodes"`) + strings.Count(answer, `{"value":true}`); n != len(asked) {
				t.Errorf("%s: %s: %d have an answer: %.300s", name, op, n, answer)
			}
			if len(answer) > wire.MaxFrame {
				t.Errorf("%s: %s: an answer of %d bytes", name, op, len(answer))
			}
		}
	}
}
