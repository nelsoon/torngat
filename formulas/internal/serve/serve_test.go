package serve

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nelsoon/torngat/formulas"
	"github.com/nelsoon/torngat/formulas/internal/formula"
	"github.com/nelsoon/torngat/formulas/internal/wire"
)

const hello = `{"protocol":1,"views":["limit/image/1","limit/instance/1","limit/network/1","limit/volume/1"],"implementation":"torngat 0.1.0"}`

const volume = `{"resource":{"name":"NAME","labels":{"team":"core"},"spec":{"volume_type":"fast","size_gib":SIZE,"delete_protection":true}},` +
	`"old":{"name":"","labels":{},"spec":{"volume_type":"","size_gib":0,"delete_protection":false}},` +
	`"project":{"name":"shop","tags":{"env":"prod"}},"request":{"method":"create"}}`

func aVolume(name string, size int) string {
	return strings.NewReplacer("NAME", name, "SIZE", fmt.Sprint(size)).Replace(volume)
}

// started is a server on a socket, and what was logged.
type started struct {
	*Server
	path string
}

func start(t testing.TB) started {
	t.Helper()
	views, err := formula.LoadViews(formulas.Views)
	if err != nil {
		t.Fatal(err)
	}
	s := started{New(formula.NewEngine(views), "cel-go 0.0.0"), filepath.Join(t.TempDir(), "s")}
	l, err := net.Listen("unix", s.path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go s.Serve(l)
	return s
}

type caller struct {
	testing.TB
	net.Conn
}

func (s started) connect(t testing.TB) caller {
	t.Helper()
	c, err := net.Dial("unix", s.path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return caller{t, c}
}

func (s started) greeted(t testing.TB) caller {
	t.Helper()
	c := s.connect(t)
	c.send(hello)
	if answer, err := c.next(); err != nil {
		t.Fatalf("%q, %v", answer, err)
	}
	return c
}

func (c caller) send(body string) {
	c.Helper()
	if err := wire.WriteFrame(c, []byte(body)); err != nil {
		c.Fatal(err)
	}
}

// next is the next body; io.EOF when the connection was closed instead.
func (c caller) next() (string, error) {
	c.SetReadDeadline(time.Now().Add(20 * time.Second))
	size, err := wire.ReadLen(c)
	if err != nil {
		return "", err
	}
	body, err := wire.ReadBody(c, size)
	return string(body), err
}

func (c caller) ask(body string) string {
	c.Helper()
	c.send(body)
	answer, err := c.next()
	if err != nil {
		c.Fatalf("%.200s: %v", body, err)
	}
	return answer
}

// Version 1, byte for byte: crates/formula-client has the other side's.
func TestTheProtocolKnownAnswers(t *testing.T) {
	c := start(t).connect(t)
	for _, turn := range [][2]string{
		{hello, `{"protocol":1,"views":["limit/image/1","limit/instance/1","limit/network/1","limit/volume/1"],"implementation":"cel-go 0.0.0"}`},
		{
			`{"id":1,"op":"check","env":"limit/instance/1","formulas":["resource.spec.vcpus <= 8","1.5 < 2.0"]}`,
			`{"id":1,"results":[{"names":["resource.spec.vcpus"],"depth":4,"nodes":5},{"failed":"not_allowed","at":0}]}`,
		},
		{
			`{"id":2,"op":"evaluate","env":"limit/volume/1","formulas":["true","resource.spec.size_gib == 9007199254740992","'é' == project.tags.x","resource"],"input":` + aVolume("data", 9007199254740993) + `}`,
			`{"id":2,"results":[{"value":true},{"value":false},{"failed":"missing_key","at":19},{"failed":"type"}]}`,
		},
		{
			`{"id":18446744073709551615,"op":"check","env":"limit/volume/1","formulas":["true"]}`,
			`{"id":18446744073709551615,"results":[{"names":[],"depth":1,"nodes":1}]}`,
		},
		// An input that is not one of the view, in one field.
		{
			`{"id":3,"op":"evaluate","env":"limit/volume/1","formulas":["true","false"],"input":` + strings.Replace(aVolume("data", 1), "fast", `","more":"`, 1) + `}`,
			`{"id":3,"results":[{"failed":"other"},{"failed":"other"}]}`,
		},
	} {
		if answer := c.ask(turn[0]); answer != turn[1] {
			t.Errorf("%s\nanswers %s\nnot     %s", turn[0], answer, turn[1])
		}
	}
}

// Each answer stands at the place of its formula: every order of four formulas whose answers differ,
// the first time each is asked and when it is kept.
func TestTheAnswersStandInTheOrderOfTheFormulas(t *testing.T) {
	c := start(t).connect(t)
	c.ask(hello)
	said := [][3]string{
		{"resource.spec.size_gib == 7", `{"value":true}`, `{"names":["resource.spec.size_gib"],"depth":4,"nodes":5}`},
		{"project.name == 'other'", `{"value":false}`, `{"names":["project.name"],"depth":3,"nodes":4}`},
		{"1 / 0 == 1", `{"failed":"arithmetic","at":2}`, `{"names":[],"depth":3,"nodes":5}`},
		{"(", `{"failed":"syntax","at":1}`, `{"failed":"syntax","at":1}`},
	}
	for n := range 4 * 4 * 4 * 4 {
		order := []int{n % 4, n / 4 % 4, n / 16 % 4, n / 64}
		var texts, values, measures []string
		for _, i := range order {
			texts = append(texts, `"`+said[i][0]+`"`)
			values = append(values, said[i][1])
			measures = append(measures, said[i][2])
		}
		formulas := `"env":"limit/volume/1","formulas":[` + strings.Join(texts, ",") + `]`
		if got, want := c.ask(`{"id":1,"op":"evaluate",`+formulas+`,"input":`+aVolume("data", 7)+`}`), `{"id":1,"results":[`+strings.Join(values, ",")+`]}`; got != want {
			t.Fatalf("%v: %s, not %s", order, got, want)
		}
		if got, want := c.ask(`{"id":2,"op":"check",`+formulas+`}`), `{"id":2,"results":[`+strings.Join(measures, ",")+`]}`; got != want {
			t.Fatalf("%v: %s, not %s", order, got, want)
		}
	}
}

// What is not in the protocol has no answer: the connection is closed, and the program goes on.
// Each answer stands at the place of its formula: every order of four formulas whose answers differ,
// the first time each is asked and when it is kept.
func TestTheAnswersStandInTheOrderOfTheFormulas(t *testing.T) {
	c := start(t).connect(t)
	c.ask(hello)
	said := [][3]string{
		{"resource.spec.size_gib == 7", `{"value":true}`, `{"names":["resource.spec.size_gib"],"depth":4,"nodes":5}`},
		{"project.name == 'other'", `{"value":false}`, `{"names":["project.name"],"depth":3,"nodes":4}`},
		{"1 / 0 == 1", `{"failed":"arithmetic","at":2}`, `{"names":[],"depth":3,"nodes":5}`},
		{"(", `{"failed":"syntax","at":1}`, `{"failed":"syntax","at":1}`},
	}
	for n := range 4 * 4 * 4 * 4 {
		order := []int{n % 4, n / 4 % 4, n / 16 % 4, n / 64}
		var texts, values, measures []string
		for _, i := range order {
			texts = append(texts, `"`+said[i][0]+`"`)
			values = append(values, said[i][1])
			measures = append(measures, said[i][2])
		}
		formulas := `"env":"limit/volume/1","formulas":[` + strings.Join(texts, ",") + `]`
		if got, want := c.ask(`{"id":1,"op":"evaluate",`+formulas+`,"input":`+aVolume("data", 7)+`}`), `{"id":1,"results":[`+strings.Join(values, ",")+`]}`; got != want {
			t.Fatalf("%v: %s, not %s", order, got, want)
		}
		if got, want := c.ask(`{"id":2,"op":"check",`+formulas+`}`), `{"id":2,"results":[`+strings.Join(measures, ",")+`]}`; got != want {
			t.Fatalf("%v: %s, not %s", order, got, want)
		}
	}
}

func TestWhatIsNotInTheProtocolClosesItsConnection(t *testing.T) {
	s := start(t)
	for _, bad := range []string{
		`{"id":1,"op":"check","env":"limit/instance/2","formulas":["true"]}`,
		`{"id":1,"op":"check","env":"limit/instance/1","formulas":[]}`,
		`{"id":1,"op":"check","env":"limit/instance/1","formulas":["true"],"more":1}`,
		`{"id":1}`,
		`true`,
		``,
	} {
		c := s.greeted(t)
		c.send(bad)
		if answer, err := c.next(); !errors.Is(err, io.EOF) {
			t.Errorf("%s: %q, %v", bad, answer, err)
		}
	}
	for _, bad := range []string{``, `{}`, `{"id":1,"op":"check","env":"limit/instance/1","formulas":["true"]}`} {
		c := s.connect(t)
		c.send(bad)
		if answer, err := c.next(); !errors.Is(err, io.EOF) {
			t.Errorf("%s as a hello: %q, %v", bad, answer, err)
		}
	}
	// One of another version is told which one is spoken here.
	c := s.connect(t)
	if answer := c.ask(strings.Replace(hello, `:1,`, `:2,`, 1)); !strings.HasPrefix(answer, `{"protocol":1,`) {
		t.Error(answer)
	}
	if _, err := c.next(); !errors.Is(err, io.EOF) {
		t.Errorf("another version goes on: %v", err)
	}
	// A frame over the bound is refused before its body.
	c = s.greeted(t)
	c.Write([]byte{0, 3, 0, 1})
	if _, err := c.next(); !errors.Is(err, io.EOF) {
		t.Error(err)
	}
	// A body that does not come does not hold its connection for long.
	c = s.greeted(t)
	c.Write([]byte{0, 0, 0, 9, '{'})
	if _, err := c.next(); !errors.Is(err, io.EOF) {
		t.Error(err)
	}
	s.greeted(t).ask(`{"id":1,"op":"check","env":"limit/instance/1","formulas":["true"]}`)
}

// Many callers at once, each with formulas and objects of its own and some with the same formulas:
// each gets the answers of its own object. Run with -race too (scripts/formulas-check.sh).
func TestCallersAtOnceSeeNothingOfEachOther(t *testing.T) {
	s := start(t)
	// Longer than any wait for a turn here, on a slow machine.
	s.within = time.Minute
	var all sync.WaitGroup
	for n := range 12 {
		c := s.greeted(t)
		all.Go(func() {
			name := fmt.Sprintf("org-%d", n)
			ask, _ := json.Marshal([]string{
				"resource.name == '" + name + "'",
				"resource.name.startsWith('org-') && resource.spec.size_gib % 12 == " + fmt.Sprint(n),
				"resource.spec.size_gib > 60",
				"'" + strings.Repeat("a", n) + "' == '' || resource.labels.owner == ''",
			})
			for i := range 100 {
				size := 12*i + n
				body := fmt.Sprintf(`{"id":%d,"op":"evaluate","env":"limit/volume/1","formulas":%s,"input":%s}`, i, ask, aVolume(name, size))
				last := `{"failed":"missing_key","at":%d}`
				if n == 0 {
					last = `{"value":true}`
				} else {
					last = fmt.Sprintf(last, n+27)
				}
				want := fmt.Sprintf(`{"id":%d,"results":[{"value":true},{"value":true},{"value":%t},%s]}`, i, size > 60, last)
				if err := wire.WriteFrame(c, []byte(body)); err != nil {
					t.Error(err)
					return
				}
				if answer, err := c.next(); answer != want || err != nil {
					t.Errorf("%s: %s, %v, not %s", name, answer, err, want)
					return
				}
			}
		})
	}
	all.Wait()
}

// Four requests are worked on at once. One that finds no turn in its time is not answered, as nobody
// waits for it, and its formulas do not run.
func TestFourRequestsRunAtOnce(t *testing.T) {
	s := start(t)
	const ask = `{"id":1,"op":"check","env":"limit/instance/1","formulas":["true"]}`
	for range atOnce {
		s.working <- struct{}{}
	}
	c := s.greeted(t)
	c.send(ask)
	if answer, err := c.next(); !errors.Is(err, io.EOF) {
		t.Fatalf("a fifth is answered: %q, %v", answer, err)
	}
	if atOnce != 4 {
		t.Error("not CONNECTIONS of crates/formula-client")
	}
	<-s.working
	s.greeted(t).ask(ask)
	if len(s.working) != atOnce-1 {
		t.Errorf("%d places are taken", len(s.working))
	}
}

func TestTheAPIWaitsLongerThanARequestMayTake(t *testing.T) {
	client, err := os.ReadFile("../../../crates/formula-client/src/client.rs")
	if err != nil {
		t.Fatal(err)
	}
	found := regexp.MustCompile(`const ANSWER_WITHIN: Duration = Duration::from_millis\((\d+)\);`).FindSubmatch(client)
	if found == nil {
		t.Fatal("the client does not say how long it waits")
	}
	waits, err := time.ParseDuration(string(found[1]) + "ms")
	if err != nil || within >= waits {
		t.Errorf("%s here, and the API waits %s (%v)", within, waits, err)
	}
}

// The formulas that a request has no time left for have no answer.
func TestARequestHasSoMuchTime(t *testing.T) {
	s := start(t)
	s.within = time.Nanosecond
	s.working = make(chan struct{}, 1)
	for {
		// With its time already over, a request may or may not find its turn.
		answer, err := s.answer([]byte(`{"id":1,"op":"check","env":"limit/instance/1","formulas":["true","true"]}`))
		if err != nil {
			t.Fatal(err)
		}
		if answer == nil {
			continue
		}
		got, _ := json.Marshal(answer)
		if want := `{"id":1,"results":[{"failed":"too_slow"},{"failed":"too_slow"}]}`; string(got) != want {
			t.Errorf("%s", got)
		}
		return
	}
}

// A panic in the library is no answer, and what it says goes nowhere.
func TestAFormulaThatPanicsHasNoAnswer(t *testing.T) {
	var logged bytes.Buffer
	defer log.SetOutput(log.Writer())
	log.SetOutput(&logged)
	result, _ := json.Marshal(guarded(func() any { panic("resource.labels.secret") }))
	if string(result) != `{"failed":"other"}` {
		t.Errorf("%s", result)
	}
	if strings.Contains(logged.String(), "secret") || !strings.Contains(logged.String(), "panic") {
		t.Errorf("logged %q", logged.String())
	}
	if answer := guarded(func() any { return truth{true} }); answer != (truth{true}) {
		t.Errorf("%v", answer)
	}
}
