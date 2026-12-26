package formula

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"cel.dev/cel-go/cel"
)

// vector is a formula on limit/instance/1 and what it gives for the object `instance`. Vectors are
// only ever added, in a file of their own: a stored formula means what it meant. They name no
// implementation, so that another one is held to them.
type vector struct {
	Formula string
	// Refused is why the check refuses it.
	Refused Reason
	// Reads are the names that the check gives for one that it takes.
	Reads []string
	// Tags are the tags that the check says it names: on condition/1 alone.
	Tags []NamedTag
	// Answer is what it gives, or Fails why it gives none.
	Answer *bool
	Fails  Reason
}

func vectors(t testing.TB, dir string) []vector {
	t.Helper()
	files, err := filepath.Glob(dir + "/vectors/*.json")
	if err != nil || len(files) == 0 {
		t.Fatalf("no vectors: %v", err)
	}
	var all []vector
	for _, file := range files {
		content, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var some []vector
		if err := json.Unmarshal(content, &some); err != nil {
			t.Fatal(err)
		}
		all = append(all, some...)
	}
	return all
}

func TestTheVectorsOfTheLanguage(t *testing.T) {
	theVectorsHold(t, views(t)["limit/instance/1"], "testdata", instance)
}

// Those of condition/1, of whose formulas the check also tells every tag, and which have times.
func TestTheVectorsOfConditions(t *testing.T) {
	theVectorsHold(t, conditions(t), "testdata/conditions", tagged)
}

func theVectorsHold(t *testing.T, v *View, dir, object string) {
	t.Helper()
	e := NewEngine(map[string]*View{v.Name: v})
	input, ok := v.Input(said(t, object))
	if !ok {
		t.Fatal("the object is not one of the view")
	}
	for _, c := range vectors(t, dir) {
		m, refused := e.Check(v, c.Formula)
		answer, failed := e.Evaluate(context.Background(), v, c.Formula, input)
		if c.Refused != "" {
			// A formula that the check refuses does not run either.
			if refused == nil || refused.Reason != c.Refused || failed == nil || failed.Reason != c.Refused {
				t.Errorf("%q: %v and %v, not refused as %s", c.Formula, refused, failed, c.Refused)
			} else if refused.At != nil && int(*refused.At) > len([]rune(c.Formula)) {
				t.Errorf("%q: refused at %d", c.Formula, *refused.At)
			}
			continue
		}
		switch {
		case refused != nil:
			t.Errorf("%q: refused as %s", c.Formula, refused.Reason)
		case !slices.Equal(m.Names, c.Reads):
			t.Errorf("%q: reads %q", c.Formula, m.Names)
		case !reflect.DeepEqual(m.Tags, c.Tags):
			t.Errorf("%q: names the tags %q", c.Formula, m.Tags)
		case c.Answer == nil && (failed == nil || failed.Reason != c.Fails):
			t.Errorf("%q: gives %v, %v, and must fail as %s", c.Formula, answer, failed, c.Fails)
		case c.Answer != nil && (failed != nil || answer != *c.Answer):
			t.Errorf("%q: gives %v, %v", c.Formula, answer, failed)
		}
	}
}

func TestWhereAFormulaIsWrongIsInCharacters(t *testing.T) {
	v := views(t)["limit/instance/1"]
	input, _ := v.Input(said(t, instance))
	for text, want := range map[string]int32{
		"'é𝄞' == '' && 1 == 'x'":             16,
		"'é𝄞' == ''\n&& resource.speck == 1": 22,
		"'é𝄞' == '' || 1.5 > 1":              14,
		"'é𝄞' != 'a' && 1 / 0 == 1":          17,
		"'é𝄞' == '' ||":                      13,
	} {
		m, f := v.make(text)
		if f == nil {
			_, f = m.run(context.Background(), input)
		}
		if f == nil || f.At == nil || *f.At != want {
			t.Errorf("%q: %+v", text, f)
		}
	}
}

func TestAViewThatCannotBeDeclaredIsRefused(t *testing.T) {
	for _, bad := range []string{
		`{}`,
		`{"a": "double"}`,
		`{"a": 1}`,
		`{"a": {}}`,
		`{"a": {"object": {}}}`,
		`{"a": {"object": "int"}}`,
		`{"a": {"set": "int"}}`,
		`{"a": {"list": "int", "map": "int"}}`,
		`{"a": {"list": {"list": "bytes"}}}`,
	} {
		if _, err := NewView("bad/1", said(t, bad)); err == nil {
			t.Errorf("%s is declared", bad)
		}
	}
}

func TestAnInputMustBeAsItsViewSays(t *testing.T) {
	v, err := NewView("test/1", said(t, `{"n": "int", "o": {"object": {"b": "bool", "s": {"list": "string"}}},
		"m": {"map": "string"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := v.Input(said(t, `{"n": -1, "o": {"b": true, "s": ["a"]}, "m": {"k": "v"}}`)); !ok {
		t.Error("a right input is refused")
	}
	for _, bad := range []string{
		`{}`,
		`{"n": 1, "o": {"b": true, "s": []}}`,
		`{"n": 1, "o": {"b": true, "s": []}, "m": {}, "more": 1}`,
		`{"n": 1, "o": {"b": true}, "m": {}}`,
		`{"n": 1, "o": {"b": true, "s": [], "more": 1}, "m": {}}`,
		`{"n": 1, "o": {"b": true, "s": [], "S": 1}, "m": {}}`,
		`{"n": 1.0, "o": {"b": true, "s": []}, "m": {}}`,
		`{"n": 1e2, "o": {"b": true, "s": []}, "m": {}}`,
		`{"n": 9223372036854775808, "o": {"b": true, "s": []}, "m": {}}`,
		`{"n": "1", "o": {"b": true, "s": []}, "m": {}}`,
		`{"n": null, "o": {"b": true, "s": []}, "m": {}}`,
		`{"n": 1, "o": {"b": 1, "s": []}, "m": {}}`,
		`{"n": 1, "o": {"b": true, "s": [1]}, "m": {}}`,
		`{"n": 1, "o": {"b": true, "s": {}}, "m": {}}`,
		`{"n": 1, "o": [], "m": {}}`,
		`{"n": 1, "o": {"b": true, "s": []}, "m": {"k": 1}}`,
		`{"n": {}, "o": {"b": true, "s": []}, "m": {}}`,
		`{"n": [], "o": {"b": true, "s": []}, "m": {}}`,
	} {
		if _, ok := v.Input(said(t, bad)); ok {
			t.Errorf("%s is taken", bad)
		}
	}
}

// The time of an input is read as one in a formula is; the tags are any texts.
func TestAnInputOfConditions(t *testing.T) {
	v := conditions(t)
	const input = `{"resource": {"tags": {TAGS}}, "request": {"time": TIME}}`
	is := func(tags, at string) bool {
		_, ok := v.Input(said(t, strings.NewReplacer("TAGS", tags, "TIME", at).Replace(input)))
		return ok
	}
	for _, at := range []string{"2027-03-01T00:00:00Z", "2027-03-01T00:00:00.123456789Z", "2027-03-01T02:00:00+02:00"} {
		if !is(`"a": "b", "": "not a name"`, `"`+at+`"`) {
			t.Errorf("%s is refused", at)
		}
	}
	for _, at := range []string{`""`, `"2027-03-01"`, `"2027-02-30T00:00:00Z"`, `"10000-01-01T00:00:00Z"`, `1803859200`, `null`, `true`} {
		if is("", at) {
			t.Errorf("%s is taken for a time", at)
		}
	}
	if is(`"a": 1`, `"2027-03-01T00:00:00Z"`) {
		t.Error("a number is taken for a tag")
	}
	if is(`"a": "b"}, "name": {`, `"2027-03-01T00:00:00Z"`) {
		t.Error("another field is taken")
	}
	// To the nanosecond.
	for at, want := range map[string]bool{"00.999999999Z": true, "01Z": false} {
		in, ok := v.Input(said(t, strings.NewReplacer("TAGS", "", "TIME", `"2027-03-01T00:00:`+at+`"`).Replace(input)))
		if got, f := NewEngine(nil).Evaluate(context.Background(), v, "request.time < timestamp('2027-03-01T00:00:01Z')", in); !ok || f != nil || got != want {
			t.Errorf("at %s: %t, %+v", at, got, f)
		}
	}
}

// What conditions have besides is in no view of the limits, whose formulas mean what they did, and
// conditions have a list of their own, shorter than that of the limits.
func TestOnlyConditionsHaveTimesAndNamedTags(t *testing.T) {
	for name, v := range views(t) {
		m, f := v.make("project.tags.env.startsWith('p') && size(project.tags) > 0")
		if f != nil || m.measured.Tags != nil {
			t.Errorf("%s: %+v, %+v", name, m, f)
		}
		if _, f := v.make("timestamp('2027-03-01T00:00:00Z') == timestamp('2027-03-01T00:00:00Z')"); f == nil || f.Reason != NotAllowed {
			t.Errorf("%s has times: %+v", name, f)
		}
	}
	v := conditions(t)
	want := []string{"!_", "@in", "_!=_", "_&&_", "_<=_", "_<_", "_==_", "_>=_", "_>_", "_?_:_", "_[_]", "_||_", "timestamp"}
	if got := slices.Sorted(maps.Keys(v.env.Functions())); !slices.Equal(got, want) {
		t.Errorf("conditions have %q", got)
	}
	for _, text := range []string{"google.protobuf.Timestamp == google.protobuf.Timestamp", "timestamp == timestamp"} {
		if _, f := v.make(text); f == nil || f.Reason != UnknownName {
			t.Errorf("%s: %+v", text, f)
		}
	}
}

// The cost limit stops a formula by itself, long before its time is over.
func TestTheCostLimitStopsAFormula(t *testing.T) {
	v, input := wide(t, 60_000)
	m, f := v.make("many.all(n, n + 1 + 1 + 1 + 1 > 0)")
	if f != nil {
		t.Fatal(f)
	}
	_, _, err := m.program.ContextEval(context.Background(), map[string]any(input))
	if err == nil || !strings.Contains(err.Error(), "cost limit exceeded") {
		t.Fatalf("not stopped by its cost: %v", err)
	}
	// It costs the same each time, so that is told from a time that was over.
	if _, f := m.run(context.Background(), input); f == nil || f.Reason != TooComplex {
		t.Fatalf("%+v", f)
	}
	// It does not end what follows.
	if m, f = v.make("many.exists(n, n == 1)"); f != nil {
		t.Fatal(f)
	}
	if out, f := m.run(context.Background(), input); f != nil || out.Value() != true {
		t.Fatalf("%v, %+v", out, f)
	}
}

// The time stops a formula also when its cost does not: here it is made without a cost limit.
func TestTheTimeStopsAFormula(t *testing.T) {
	v, input := wide(t, 60_000)
	tree, issues := v.env.Compile("many.all(n, many.all(o, n + o > 0 || true))")
	if issues.Err() != nil {
		t.Fatal(issues.Err())
	}
	program, err := v.env.Program(tree, cel.InterruptCheckFrequency(1))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), Within)
	defer cancel()
	start := time.Now()
	_, f := (&made{program: program}).run(ctx, input)
	if f == nil || f.Reason != TooSlow {
		t.Fatalf("%+v", f)
	}
	if took := time.Since(start); took > 10*Within {
		t.Errorf("took %s", took)
	}
}

// An answer that comes after the time is over is none.
func TestALateAnswerIsNone(t *testing.T) {
	e := NewEngine(views(t))
	v := e.Views["limit/instance/1"]
	input, _ := v.Input(said(t, instance))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, f := e.Evaluate(ctx, v, "true", input); f == nil || f.Reason != TooSlow {
		t.Errorf("%+v", f)
	}

	// The time ends while the formula runs, where cel-go does not look: when the object is read.
	ctx, cancel = context.WithCancel(context.Background())
	late := maps.Clone(input)
	late["resource"] = func() any {
		cancel()
		return input["resource"]
	}
	if _, f := e.Evaluate(ctx, v, "resource.spec.vcpus == 4", late); f == nil || f.Reason != TooSlow {
		t.Errorf("an answer after the time: %+v", f)
	}
	if ctx.Err() == nil {
		t.Error("the object was not read")
	}
}

func wide(t testing.TB, n int) (*View, Input) {
	t.Helper()
	v, err := NewView("test/1", said(t, `{"many": {"list": "int"}, "big": "string"}`))
	if err != nil {
		t.Fatal(err)
	}
	many := make([]any, n)
	for i := range many {
		many[i] = int64(i % 10)
	}
	return v, Input{"many": many, "big": strings.Repeat("a", 120<<10)}
}

// What cel-go does not count or has got wrong before is not in the allowed part, whatever the types
// around it: every function of the library that is not in the list is refused by name.
func TestNoOtherFunctionOfTheLibraryIsAllowed(t *testing.T) {
	v := views(t)["limit/instance/1"]
	std, err := cel.NewEnv()
	if err != nil {
		t.Fatal(err)
	}
	refused := 0
	for name := range std.Functions() {
		if _, ok := functions[name]; ok || name == "in" || strings.ContainsAny(name, "_@!-") {
			continue
		}
		refused++
		for _, text := range []string{name + "('a')", "'a'." + name + "()", "'a'." + name + "('b', 1)"} {
			if _, f := v.make(text); f == nil || f.Reason != NotAllowed {
				t.Errorf("%s: %+v", text, f)
			}
		}
	}
	if refused < 20 {
		t.Errorf("only %d other functions: are the names still read right?", refused)
	}
	for name := range v.env.Functions() {
		if _, ok := functions[name]; !ok {
			t.Errorf("the environment has %s", name)
		}
	}
}

func TestTheEngineKeepsSoManyFormulas(t *testing.T) {
	e := NewEngine(views(t))
	one, other := e.Views["limit/instance/1"], e.Views["limit/volume/1"]
	first, _ := e.get(one, "true")
	if again, _ := e.get(one, "true"); again != first {
		t.Error("made again")
	}
	if there, _ := e.get(other, "true"); there == first {
		t.Error("kept without its view")
	}
	// The text does not change what a name is in the other view.
	if _, f := e.Check(one, "resource.spec.vcpus > 1"); f != nil {
		t.Error(f)
	}
	if _, f := e.Check(other, "resource.spec.vcpus > 1"); f == nil || f.Reason != UnknownName {
		t.Errorf("%+v", f)
	}
	for i := range maxKept {
		if _, f := e.get(one, strings.Repeat(" ", i%1000)+strings.Repeat("!", i/1000*2)+"true"); f != nil {
			t.Fatal(f)
		}
		e.get(one, "true")
	}
	if len(e.kept) != maxKept || e.order.Len() != maxKept {
		t.Errorf("keeps %d and %d", len(e.kept), e.order.Len())
	}
	if again, _ := e.get(one, "true"); again != first {
		t.Error("the last used one was dropped")
	}
	if e.kept[key{other, "true"}] != nil {
		t.Error("the one not used for the longest time is still there")
	}
}

// As many as are kept, each of the form that takes the most of those that the bounds let through.
func TestTheLargestFormulasThatAreKeptFitInMemory(t *testing.T) {
	keptFit(t, views(t)["limit/instance/1"], strings.Repeat("resource.spec.disks.exists(d,d.volume=='a')||", 13)+"%04d==1")
}

// The same of conditions, which are kept by a program of their own.
func TestTheLargestConditionsThatAreKeptFitInMemory(t *testing.T) {
	var keys, values []string
	for i := range 160 {
		keys = append(keys, fmt.Sprintf("'%c%c'in resource.tags", 'a'+i/26, 'a'+i%26))
		values = append(values, fmt.Sprintf("'%c%c'", 'a'+i/26, 'a'+i%26))
	}
	for name, text := range map[string]string{
		"times":  strings.Repeat("request.time!=timestamp('2027-03-01T05:30:00.123456788+05:30')&&", 15),
		"tags":   strings.Repeat("resource.tags.a!='c'&&", 42),
		"keys":   strings.Join(keys[:38], "||") + "||",
		"values": "resource.tags.a in[" + strings.Join(values, ",") + "]||",
	} {
		t.Run(name, func(t *testing.T) { keptFit(t, conditions(t), text+"%04d==1") })
	}
}

// keptFit keeps as many formulas on v as are kept, each with its number in `format` and as long as one
// can be, and looks at what they take.
func keptFit(t *testing.T, v *View, format string) {
	t.Helper()
	e := NewEngine(nil)
	heap := func() int {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return int(m.HeapAlloc)
	}
	before := heap()
	for i := range maxKept {
		text := fmt.Sprintf(format, i)
		text += strings.Repeat(" ", MaxBytes-len(text))
		if _, f := e.get(v, text); f != nil {
			t.Fatalf("%+v", f)
		}
	}
	took := heap() - before
	t.Logf("%d formulas: %d MiB", len(e.kept), took>>20)
	if took > 100<<20 {
		t.Errorf("%d MiB", took>>20)
	}
	runtime.KeepAlive(e)
}

// Formulas sent to be checked take the place of none that runs.
func TestACheckKeepsNothing(t *testing.T) {
	e := NewEngine(views(t))
	v := e.Views["limit/instance/1"]
	if _, f := e.Check(v, "true"); f != nil {
		t.Fatal(f)
	}
	if len(e.kept) != 0 || e.order.Len() != 0 {
		t.Errorf("keeps %d", len(e.kept))
	}
	first, _ := e.get(v, "true")
	if m, f := e.Check(v, "true"); f != nil || m.Nodes != first.measured.Nodes || len(e.kept) != 1 {
		t.Errorf("%+v, %v, keeps %d", m, f, len(e.kept))
	}
}

// Whoever tries formulas that no limit has puts none out that a limit is made of, nor the order in
// which they go. The answer is the one of an evaluation, of a kept formula too.
func TestATrialLeavesTheKeptFormulasAsTheyWere(t *testing.T) {
	e := NewEngine(views(t))
	v := e.Views["limit/instance/1"]
	input, _ := v.Input(said(t, instance))
	var kept []string
	for i := range maxKept {
		kept = append(kept, fmt.Sprintf("%d < 1000", i))
		if value, f := e.Evaluate(context.Background(), v, kept[i], input); f != nil || value != (i < 1000) {
			t.Fatalf("%s: %t, %+v", kept[i], value, f)
		}
	}
	oldest, _ := e.look(v, kept[0])
	for i := range maxKept {
		if value, f := e.Try(context.Background(), v, fmt.Sprintf("%d >= 1000", i), input); f != nil || value != (i >= 1000) {
			t.Fatalf("%d: %t, %+v", i, value, f)
		}
	}
	if value, f := e.Try(context.Background(), v, kept[0], input); f != nil || !value {
		t.Errorf("%t, %+v", value, f)
	}
	if again, _ := e.look(v, kept[0]); again != oldest {
		t.Error("made again")
	}
	if len(e.kept) != maxKept {
		t.Errorf("keeps %d", len(e.kept))
	}
	at := e.order.Back()
	for _, text := range kept {
		if at.Value.(entry).text != text {
			t.Fatalf("%s is in the place of %s", at.Value.(entry).text, text)
		}
		at = at.Prev()
	}
	// One that cannot be kept has the reason of an evaluation.
	if _, f := e.Try(context.Background(), v, "resource.none", input); f == nil || f.Reason != UnknownName {
		t.Errorf("%+v", f)
	}
}

func TestTheImplementationIsTheOneThatIsBuiltIn(t *testing.T) {
	content, err := os.ReadFile("../../go.mod")
	if err != nil {
		t.Fatal(err)
	}
	version, _ := strings.CutPrefix(Implementation, "cel-go ")
	if !strings.Contains(string(content), "cel.dev/cel-go v"+version+"\n") {
		t.Errorf("go.mod does not have %s", Implementation)
	}
}
