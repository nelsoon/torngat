package formula

import (
	"context"
	"encoding/json"
	"maps"
	"math"
	"math/rand/v2"
	"os"
	"slices"
	"strconv"
	"testing"

	"cel.dev/cel-go/common/types"
)

var (
	someNumbers = []int64{0, 0, 1, 1, -1, 2, 3, -3, 7, 8, 10, 1024, math.MaxInt64, math.MinInt64,
		math.MaxInt64 - 1, math.MinInt64 + 1, 1 << 32, 1<<53 + 1, 3037000500, 1 << 62}
	someTexts = []string{"", "", "a", "b", "ab", "abc", "dev", "prod", "env", "team", "é", "e\u0301",
		"𝄞", "\uffff", "a\nb", "it's", `q"q`, `b\s`, "0", "true"}
	someKeys = []string{"env", "team", "a", "missing"}
	// Some are the same moment, and some a nanosecond or a leap day apart.
	someTimes = []string{"2027-03-01T00:00:00Z", "2027-03-01T00:00:00.0Z", "2027-03-01T05:30:00+05:30",
		"2027-02-28T23:59:00-00:01", "2027-02-28T23:59:59.999999999Z", "2027-03-01T00:00:00.000000001Z",
		"2027-03-01T00:00:00+01:00", "2028-02-29T23:59:59Z", "2028-03-01T00:00:00Z", "2100-02-28T23:59:59Z",
		"2100-03-01T00:59:59+01:00", "1969-12-31T23:59:59.5Z", "1970-01-01T00:00:00Z", "2000-02-29T12:00:00Z",
		"0001-01-01T00:00:00Z", "0001-01-01T00:01:00+00:01", "9999-12-31T23:59:59.999999999Z"}
)

// The names of limit/instance/1 by their type.
var namesOf = map[string][]string{
	"int": {"resource.spec.vcpus", "resource.spec.memory_mib", "old.spec.vcpus",
		"resource.spec.boot_disk.size_gib"},
	"string": {"resource.name", "project.name", "request.method", "resource.spec.power_state",
		"resource.spec.boot_disk.image.name"},
	"bool":  {"resource.spec.boot_disk.keep", "resource.spec.boot_disk.image.platform"},
	"texts": {"resource.spec.capabilities"},
	"map":   {"resource.labels", "old.labels", "project.tags"},
	"disks": {"resource.spec.disks", "old.spec.disks"},
}

// maker makes formulas whose types are right.
type maker struct {
	*rand.Rand
	// the name of the loop around and its type
	loop, loopType string
}

func pick[T any](m *maker, of []T) T { return of[m.IntN(len(of))] }

func (m *maker) name(t string) *node {
	if m.loopType == t && m.IntN(2) == 0 {
		return &node{op: "name", s: m.loop}
	}
	if m.loopType == "disk" && t == "string" && m.IntN(2) == 0 {
		return &node{op: "field", s: "volume", parts: []*node{{op: "name", s: m.loop}}}
	}
	return &node{op: "name", s: pick(m, namesOf[t])}
}

func (m *maker) constant(t string) *node {
	switch t {
	case "int":
		return &node{op: "int", n: pick(m, someNumbers)}
	case "string":
		return &node{op: "string", s: pick(m, someTexts), form: m.IntN(4)}
	}
	return &node{op: "bool", b: m.IntN(2) == 0}
}

func (m *maker) list(of string, depth int) *node {
	n := part("list")
	for range 1 + m.IntN(4) {
		n.parts = append(n.parts, m.of(of, depth-1))
	}
	return n
}

// of makes a formula of a type: int, string, bool, ints, texts, map or disks.
func (m *maker) of(t string, depth int) *node {
	leaf := depth <= 0 || m.IntN(6) == 0
	switch t {
	case "map", "disks":
		return m.name(t)
	case "ints":
		return m.list("int", depth)
	case "texts":
		if leaf || m.IntN(3) == 0 {
			return m.name(t)
		}
		return m.list("string", depth)
	}
	if leaf {
		if m.IntN(3) > 0 {
			return m.name(t)
		}
		return m.constant(t)
	}
	if m.IntN(14) == 0 {
		return part("cond", m.of("bool", depth-1), m.of(t, depth-1), m.of(t, depth-1))
	}
	switch t {
	case "int":
		return m.number(depth - 1)
	case "string":
		switch m.IntN(4) {
		case 0:
			return part("index", m.of("map", 0), m.constant("string"))
		case 1:
			return &node{op: "field", s: pick(m, someKeys), parts: []*node{m.of("map", 0)}}
		case 2:
			return part("index", m.of("texts", depth-1), m.of("int", 0))
		}
		return part("+", m.of("string", depth-1), m.of("string", depth-1))
	}
	return m.truth(depth - 1)
}

func (m *maker) number(depth int) *node {
	switch m.IntN(8) {
	case 0:
		return part("neg", m.of("int", depth))
	case 1, 2:
		of := pick(m, []string{"string", "ints", "texts", "map", "disks"})
		return &node{op: "size", form: m.IntN(2), parts: []*node{m.of(of, depth)}}
	case 3:
		return part("index", m.of("ints", depth), m.of("int", 0))
	}
	return part(pick(m, []string{"+", "-", "*", "/", "%"}), m.of("int", depth), m.of("int", depth))
}

func (m *maker) truth(depth int) *node {
	of := func(t string) *node { return m.of(t, depth) }
	switch m.IntN(14) {
	case 0, 1:
		return part("and", of("bool"), of("bool"))
	case 2, 3:
		return part("or", of("bool"), of("bool"))
	case 4:
		return part("not", of("bool"))
	case 5:
		t := pick(m, []string{"int", "string", "bool", "ints", "texts", "map"})
		return part(pick(m, []string{"==", "!="}), of(t), of(t))
	case 6, 7, 8:
		t := pick(m, []string{"int", "int", "string", "bool"})
		return part(pick(m, []string{"<", "<=", ">", ">="}), of(t), of(t))
	case 9:
		if m.IntN(2) == 0 {
			return part("in", of("int"), of("ints"))
		}
		return part("in", of("string"), of(pick(m, []string{"texts", "map"})))
	case 10:
		return &node{op: "has", s: pick(m, someKeys), parts: []*node{of("map")}}
	case 11:
		return part(pick(m, []string{"contains", "startsWith", "endsWith"}), of("string"), of("string"))
	}
	if m.loop != "" {
		return of("bool")
	}
	over := pick(m, []string{"ints", "texts", "map", "disks"})
	n := part(pick(m, []string{"all", "exists"}), of(over))
	n.s = pick(m, []string{"v", "d"})
	inside := *m
	inside.loop = n.s
	inside.loopType = map[string]string{"ints": "int", "texts": "string", "map": "string", "disks": "disk"}[over]
	n.parts = append(n.parts, inside.of("bool", depth))
	return n
}

// condition makes a formula on condition/1: the tags in each of their forms, times, and constants.
func (m *maker) condition(depth int) *node {
	of := func() *node { return m.condition(depth - 1) }
	if depth > 0 {
		switch m.IntN(6) {
		case 0, 1:
			return part("and", of(), of())
		case 2, 3:
			return part("or", of(), of())
		case 4:
			return part("not", of())
		}
		if m.IntN(3) == 0 {
			return part("cond", of(), of(), of())
		}
	}
	tags := &node{op: "name", s: "resource.tags"}
	key := &node{op: "string", s: pick(m, someKeys), form: m.IntN(4)}
	tag := &node{op: "field", s: key.s, parts: []*node{tags}}
	if m.IntN(2) == 0 {
		tag = part("index", tags, key)
	}
	equal := pick(m, []string{"==", "!="})
	switch m.IntN(9) {
	case 0:
		return &node{op: "has", s: key.s, parts: []*node{tags}}
	case 1:
		return part("in", key, tags)
	case 2:
		return part("in", tag, part("list", m.constant("string"), m.constant("string"), m.constant("string")))
	case 3:
		return part(equal, m.constant("string"), tag)
	case 4:
		return part(equal, tag, m.constant("string"))
	case 5:
		of := pick(m, []string{"int", "string", "bool"})
		if m.IntN(2) == 0 {
			return part("in", m.constant(of), part("list", m.constant(of), m.constant(of)))
		}
		return part(equal, m.constant(of), m.constant(of))
	}
	return part(pick(m, []string{"<", "<=", ">", ">=", equal}), m.time(2), m.time(2))
}

func (m *maker) time(depth int) *node {
	switch at := m.IntN(6); {
	case at < 3:
		return &node{op: "time", s: pick(m, someTimes), form: m.IntN(4)}
	case at == 3 && depth > 0:
		return part("cond", m.condition(0), m.time(depth-1), m.time(depth-1))
	}
	return &node{op: "name", s: "request.time"}
}

// object makes a value of a type of a view, and gives every field in it its whole name.
func (m *maker) object(k *kind, name string, named map[string]any) any {
	if k.fields != nil {
		all := map[string]any{}
		for _, field := range slices.Sorted(maps.Keys(k.fields)) {
			all[field] = m.object(k.fields[field], name+"."+field, named)
		}
		return all
	}
	var v any
	switch k.t.Kind() {
	case types.IntKind:
		v = pick(m, someNumbers)
	case types.StringKind:
		v = pick(m, someTexts)
	case types.BoolKind:
		v = m.IntN(2) == 0
	case types.TimestampKind:
		text := pick(m, someTimes)
		named[name] = momentOf(text)
		at, _ := instant(text)
		return at
	case types.ListKind:
		list := []any{}
		for range m.IntN(4) {
			list = append(list, m.object(k.element, name, named))
		}
		v = list
	default:
		all := map[string]any{}
		for range m.IntN(3) {
			all[pick(m, someKeys[:3])] = m.object(k.element, name, named)
		}
		v = all
	}
	named[name] = v
	return v
}

// differences runs `count` formulas on both evaluators, and gives those whose answers differ.
func differences(t *testing.T, s second, seed uint64, count int) (differ []string, failed int) {
	limit := func(m *maker) *node { return m.of("bool", 1+m.IntN(5)) }
	return differencesOf(t, views(t)["limit/instance/1"], limit, s, seed, count)
}

func conditionDifferences(t *testing.T, s second, seed uint64, count int) (differ []string, failed int) {
	condition := func(m *maker) *node { return m.condition(m.IntN(5)) }
	return differencesOf(t, conditions(t), condition, s, seed, count)
}

func differencesOf(t *testing.T, v *View, makes func(*maker) *node, s second, seed uint64, count int) (differ []string, failed int) {
	m := &maker{Rand: rand.New(rand.NewPCG(seed, 0))}
	refused := 0
	for range count {
		formula := makes(m)
		made, f := v.make(formula.String())
		if f != nil {
			// Its size alone can be wrong with it.
			if f.Reason != TooComplex {
				t.Fatalf("%s: refused: %s", formula, f.Reason)
			}
			refused++
			continue
		}
		input, named := Input{}, map[string]any{}
		for _, name := range slices.Sorted(maps.Keys(v.fields)) {
			input[name] = m.object(v.fields[name], name, named)
		}
		got, f := made.run(context.Background(), input)
		want := s.eval(formula, named)
		if f != nil {
			failed++
		}
		if isError(want) != (f != nil) || f == nil && got.Value() != want {
			on, _ := json.Marshal(input)
			differ = append(differ, formula.String()+" on "+string(on))
		}
	}
	if refused > count/4 {
		t.Fatalf("%d of %d were not compared", refused, count)
	}
	return differ, failed
}

// Generated formulas give the same answer in cel-go and in the second evaluator, on generated
// objects. TORNGAT_FORMULAS is how many; every seed is another set of them.
func TestTwoEvaluatorsGiveTheSameAnswers(t *testing.T) {
	theSameAnswers(t, differences)
}

func TestTwoEvaluatorsGiveTheSameAnswersToConditions(t *testing.T) {
	theSameAnswers(t, conditionDifferences)
}

func theSameAnswers(t *testing.T, differences func(*testing.T, second, uint64, int) ([]string, int)) {
	t.Helper()
	count, seed := 20_000, rand.Uint64()
	if n, err := strconv.Atoi(os.Getenv("TORNGAT_FORMULAS")); err == nil {
		count = n
	}
	if n, err := strconv.ParseUint(os.Getenv("TORNGAT_SEED"), 10, 64); err == nil {
		seed = n
	}
	differ, failed := differences(t, second{}, seed, count)
	for _, d := range differ[:min(len(differ), 5)] {
		t.Error(d)
	}
	t.Logf("TORNGAT_SEED=%d: %d formulas, %d gave no answer, %d differ", seed, count, failed, len(differ))
	if failed < count/50 || failed > count/2 {
		t.Errorf("%d of %d gave no answer: the generator is off", failed, count)
	}
}

// The comparison finds an evaluator that is wrong in one way.
func TestTheComparisonFindsAPlantedBug(t *testing.T) {
	for _, bug := range []string{"and", "modulo"} {
		if differ, _ := differences(t, second{bug}, 1, 20_000); len(differ) == 0 {
			t.Errorf("%s: not found", bug)
		}
	}
	for _, bug := range []string{"and", "offset"} {
		if differ, _ := conditionDifferences(t, second{bug}, 1, 20_000); len(differ) == 0 {
			t.Errorf("%s: not found in conditions", bug)
		}
	}
}

// What the generator makes has every part of the language that is allowed.
func TestTheGeneratorMakesEveryAllowedPart(t *testing.T) {
	makes(t, func(m *maker) *node { return m.of("bool", 5) }, []string{"int", "string", "bool", "name",
		"list", "not", "neg", "cond", "or", "and", "==",
		"!=", "<", "<=", ">", ">=", "in", "+", "-", "*", "/", "%", "index", "field", "has", "size",
		"contains", "startsWith", "endsWith", "all", "exists"})
	makes(t, func(m *maker) *node { return m.condition(5) }, []string{"int", "string", "bool", "name",
		"list", "time", "not", "cond", "or", "and", "==",
		"!=", "<", "<=", ">", ">=", "in", "index", "field", "has"})
}

func makes(t *testing.T, one func(*maker) *node, want []string) {
	t.Helper()
	m := &maker{Rand: rand.New(rand.NewPCG(1, 0))}
	seen := map[string]bool{}
	var look func(n *node)
	look = func(n *node) {
		seen[n.op] = true
		for _, p := range n.parts {
			look(p)
		}
	}
	for range 5_000 {
		look(one(m))
	}
	slices.Sort(want)
	if got := slices.Sorted(maps.Keys(seen)); !slices.Equal(got, want) {
		t.Errorf("makes %v", got)
	}
}
