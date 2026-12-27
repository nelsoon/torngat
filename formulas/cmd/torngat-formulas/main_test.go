package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nelsoon/torngat/formulas/internal/wire"
)

// The program itself, as it is built for the image.

const (
	hello = `{"protocol":1,"views":[],"implementation":"test"}`
	// memoryMax is MemoryMax= of the program's unit.
	memoryMax = 256 << 20
	// asMade is the mode of the socket's directory as the unit makes it.
	asMade = fs.ModeSetgid | 0o750
)

type program struct {
	*exec.Cmd
	socket string
	// what it wrote; read it only after stop
	said bytes.Buffer
}

func run(t *testing.T, args ...string) *program {
	t.Helper()
	// Not t.TempDir: with the test's name in it a socket's path can be too long.
	dir, err := os.MkdirTemp("", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if err := os.Chmod(dir, asMade); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "torngat-formulas")
	build := exec.Command("go", "build", "-trimpath", "-o", bin, ".")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	p := &program{socket: filepath.Join(dir, "s")}
	// A socket that an earlier run left there is no hindrance.
	if l, err := net.ListenUnix("unix", &net.UnixAddr{Name: p.socket, Net: "unix"}); err == nil {
		l.SetUnlinkOnClose(false)
		l.Close()
	}
	p.Cmd = exec.Command(bin, append([]string{p.socket}, args...)...)
	p.Env = append(os.Environ(), "GOMAXPROCS="+ofUnit(t, "Environment=GOMAXPROCS"))
	p.Stdout, p.Stderr = &p.said, &p.said
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.stop)
	for range 200 {
		if c, err := net.Dial("unix", p.socket); err == nil {
			c.Close()
			return p
		}
		time.Sleep(20 * time.Millisecond)
	}
	p.stop()
	t.Fatalf("never ready: %s", p.said.String())
	return nil
}

// No socket is bound where another user could put one in its place or reach it.
func TestTheSocketsDirectoryIsItsOwn(t *testing.T) {
	dir := t.TempDir()
	at := filepath.Join(dir, "d")
	if err := os.Mkdir(at, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(at, link); err != nil {
		t.Fatal(err)
	}
	refused := func(what, dir, says string) {
		t.Helper()
		if err := serveOn(filepath.Join(dir, "s")); err == nil || !strings.Contains(err.Error(), says) {
			t.Errorf("%s: %v", what, err)
		}
		if _, err := os.Lstat(filepath.Join(dir, "s")); err == nil {
			t.Errorf("%s: a socket is there", what)
		}
	}
	for _, mode := range []fs.FileMode{0o700, 0o750, 0o777, fs.ModeSetgid | 0o770, fs.ModeSetgid | 0o751, asMade | fs.ModeSticky} {
		if err := os.Chmod(at, mode); err != nil {
			t.Fatal(err)
		}
		refused(mode.String(), at, "not dg")
	}
	if err := os.Chmod(at, asMade); err != nil {
		t.Fatal(err)
	}
	if err := checkDirectory(at, os.Geteuid()); err != nil {
		t.Error(err)
	}
	if err := checkDirectory(at, os.Geteuid()+1); err == nil || !strings.Contains(err.Error(), "is of user") {
		t.Errorf("another user's: %v", err)
	}
	refused("a link", link, "not dg")
	refused("not there", filepath.Join(dir, "none"), "no such file")
}

func (p *program) stop() {
	p.Process.Kill()
	p.Wait()
}

// ask sends one request on a connection of its own.
func (p *program) ask(body string) (string, error) {
	c, err := net.Dial("unix", p.socket)
	if err != nil {
		return "", err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(20 * time.Second))
	var answer []byte
	for _, b := range []string{hello, body} {
		if err := wire.WriteFrame(c, []byte(b)); err != nil {
			return "", err
		}
		size, err := wire.ReadLen(c)
		if err != nil {
			return "", err
		}
		if answer, err = wire.ReadBody(c, size); err != nil {
			return "", err
		}
	}
	return string(answer), nil
}

// ofUnit is what the program's unit sets key to.
func ofUnit(t *testing.T, key string) string {
	t.Helper()
	unit, err := os.ReadFile("../../../image/sysext/tree/usr/lib/systemd/system/torngat-formulas.service")
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(string(unit)) {
		if value, ok := strings.CutPrefix(line, key+"="); ok {
			return strings.TrimSpace(value)
		}
	}
	t.Fatalf("no %s= in the unit", key)
	return ""
}

// status is a number of the kernel's about it.
func (p *program) status(t *testing.T, key string) int {
	t.Helper()
	status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", p.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(string(status)) {
		if value, ok := strings.CutPrefix(line, key+":"); ok {
			n, err := strconv.Atoi(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(value), "kB")))
			if err != nil {
				t.Fatal(err)
			}
			return n
		}
	}
	t.Fatalf("no %s", key)
	return 0
}

// peak is the most memory that it has had, in bytes.
func (p *program) peak(t *testing.T) int {
	t.Helper()
	return p.status(t, "VmHWM") << 10
}

// Go keeps the threads that it starts, as many as it counts processors and some more: with the number
// of the unit they stay far under the unit's limit on a machine of any size. A number that the program
// set itself would come too late.
func TestItsThreadsStayUnderItsLimit(t *testing.T) {
	limit, err := strconv.Atoi(ofUnit(t, "TasksMax"))
	if err != nil {
		t.Fatal(err)
	}
	p := run(t)
	costlyRequests(t, p)
	threads := p.status(t, "Threads")
	t.Logf("%d threads of %d", threads, limit)
	if threads > limit/2 {
		t.Errorf("%d threads of the %d that the unit lets it have", threads, limit)
	}
}

// instance is an object with 16 disks and a label as long as a request can hold.
func instance(label string) string {
	spec := `{"vcpus":0,"memory_mib":0,"power_state":"","capabilities":[],"boot_disk":{"volume_type":"","size_gib":0,"keep":false,"image":{"name":"","platform":false}},"disks":[%s],"interfaces":[]}`
	object := `{"name":"n","labels":{"a":"%s"},"spec":` + spec + `}`
	disks := strings.TrimSuffix(strings.Repeat(`{"volume":"a"},`, 16), ",")
	return `{"resource":` + fmt.Sprintf(object, label, disks) + `,"old":` + fmt.Sprintf(object, "", "") +
		`,"project":{"name":"p","tags":{}},"request":{"method":"create"}}`
}

func request(op string, formulas []string, input string) string {
	texts, _ := json.Marshal(formulas)
	if op == "check" {
		input = ""
	} else {
		input = `,"keep":true,"input":` + input
	}
	return fmt.Sprintf(`{"id":1,"op":"%s","env":"limit/instance/1","formulas":%s%s}`, op, texts, input)
}

// Nothing of a formula or an object is written out, whatever is wrong with it: the library's parser,
// left to itself, writes to the standard error.
func TestNothingOfAFormulaIsLogged(t *testing.T) {
	p := run(t)
	object := instance("SECRET")
	for _, text := range []string{
		"resource.labels.a == 'SECRET'", "SECRET", "SECRET(1)", "'SECRET", "SECRET #", "'\\qSECRET'", "$SECRET",
		"resource.SECRET", "resource.labels.SECRET == ''", "resource.labels.`SECRET` == ''", "`SECRET", "1 / 0 == size('SECRET')",
		"((((((((((((((((((((((((((((((((((((SECRET", "9999999999999999999999 == SECRET",
	} {
		for _, op := range []string{"check", "evaluate"} {
			answer, err := p.ask(request(op, []string{text}, object))
			if err != nil || strings.Contains(answer, "SECRET") {
				t.Errorf("%s %q: %s, %v", op, text, answer, err)
			}
		}
	}
	if answer, err := p.ask(`{"SECRET":1}`); err == nil {
		t.Errorf("answered %s", answer)
	}
	p.stop()
	if got := p.said.String(); got != "ready\nclosed a connection that did not keep to the protocol\n" {
		t.Errorf("logged %q", got)
	}
}

// Four requests at once, each the most costly that the bounds let through: a formula has an answer
// or none, all within the time of a request, and the program stays under the kernel's limit.
func TestFourCostlyRequestsAtOnceStayUnderTheMemoryLimit(t *testing.T) {
	p := run(t)
	small := p.peak(t)
	costlyRequests(t, p)
	peak := p.peak(t)
	t.Logf("%d MiB before, %d MiB at most", small>>20, peak>>20)
	if peak > memoryMax*3/4 {
		t.Errorf("%d MiB of the %d MiB that the kernel gives", peak>>20, memoryMax>>20)
	}
	if answer, err := p.ask(request("evaluate", []string{"true"}, instance(""))); err != nil || !strings.Contains(answer, `"value":true`) {
		t.Errorf("%s, %v", answer, err)
	}
}

// costlyRequests has four callers at once ask it 20 times each.
func costlyRequests(t *testing.T, p *program) {
	t.Helper()
	object := instance(strings.Repeat("a", 125<<10))
	joined := "resource.labels.a" + strings.Repeat("+resource.labels.a", 14)
	costly := []string{
		"resource.spec.disks.all(d, size(" + joined + ") > 0)",
		"resource.spec.disks.all(d, " + joined + " != d.volume)",
		"size(" + joined + ") > 1",
		"resource.spec.disks.all(d, [" + strings.Repeat("resource.labels.a, ", 40) + "d.volume].size() > 0)",
		"resource.spec.disks.all(d, resource.labels.a.contains('" + strings.Repeat("a", 500) + "b') || true)",
		"resource.spec.disks.all(d, [" + strings.Repeat("resource, ", 60) + "old].size() > 0)",
	}
	var all sync.WaitGroup
	times := make(chan time.Duration, 4*20)
	for caller := range 4 {
		all.Go(func() {
			for round := range 20 {
				var formulas []string
				for i := range wire.MaxFormulas {
					// A text of its own each time: none is kept already.
					formulas = append(formulas, costly[i%len(costly)]+strings.Repeat(" ", round*8+i)+strings.Repeat("\t", caller))
				}
				start := time.Now()
				answer, err := p.ask(request("evaluate", formulas, object))
				if err != nil {
					t.Error(err)
					return
				}
				times <- time.Since(start)
				if round == 0 && caller == 0 {
					t.Logf("%s in %s", answer, time.Since(start))
				}
			}
		})
	}
	all.Wait()
	close(times)
	took := []time.Duration{}
	for one := range times {
		took = append(took, one)
	}
	slices.Sort(took)
	if len(took) != cap(times) {
		t.Fatalf("%d requests have an answer", len(took))
	}
	// The API waits 250 ms: a figure to look at on a machine without other load. Here each request is
	// only answered in a bounded time.
	t.Logf("half of the requests within %s, all within %s", took[len(took)/2], took[len(took)-1])
	if took[len(took)-1] > 5*time.Second {
		t.Errorf("a request took %s", took[len(took)-1])
	}
}

// One program serves the limits or the conditions, by its argument: neither answers the other's view.
func TestAProgramServesLimitsOrConditions(t *testing.T) {
	limits, conditions := run(t), run(t, "conditions")
	onLimits := request("check", []string{"true"}, "")
	onConditions := strings.Replace(onLimits, "limit/instance/1", "condition/1", 1)
	for _, c := range []struct {
		p        *program
		asked    string
		answered bool
	}{{limits, onLimits, true}, {limits, onConditions, false}, {conditions, onConditions, true}, {conditions, onLimits, false}} {
		if answer, err := c.p.ask(c.asked); (err == nil) != c.answered {
			t.Errorf("%s: %q, %v", c.asked, answer, err)
		}
	}
	for _, args := range [][]string{{}, {"s", "limits"}, {"s", ""}, {"s", "conditions", "limits"}} {
		if out, err := exec.Command(limits.Path, args...).CombinedOutput(); err == nil || !strings.Contains(string(out), "usage: ") {
			t.Errorf("%q: %s, %v", args, out, err)
		}
	}
}

// A smoke test: with four callers keeping the limits' program at its most costly requests, half of the
// lone conditions asked of a program of their own are answered within the 250 ms that the API waits.
// The log has the times. What holds the two apart is that each serves its own view alone
// (TestAProgramServesLimitsOrConditions) and has a unit of its own (crates/torngatd).
func TestAConditionIsAnsweredWhileTheLimitsAreBusy(t *testing.T) {
	limits, conditions := run(t), run(t, "conditions")
	const one = `{"id":1,"op":"evaluate","env":"condition/1","formulas":["resource.tags.env == 'prod'"],` +
		`"keep":true,"input":{"resource":{"tags":{"env":"prod"}},"request":{"time":"2027-03-01T00:00:00Z"}}}`
	var took []time.Duration
	var asker sync.WaitGroup
	end := make(chan struct{})
	stop := sync.OnceFunc(func() {
		close(end)
		asker.Wait()
	})
	defer stop()
	asker.Go(func() {
		for {
			select {
			case <-end:
				return
			default:
			}
			start := time.Now()
			answer, err := conditions.ask(one)
			took = append(took, time.Since(start))
			if err != nil || !strings.Contains(answer, `[{"value":true}]`) {
				t.Errorf("%s, %v", answer, err)
				return
			}
		}
	})
	costlyRequests(t, limits)
	stop()
	slices.Sort(took)
	half := took[len(took)/2]
	t.Logf("%d conditions, half within %s, all within %s", len(took), half, took[len(took)-1])
	if half > 250*time.Millisecond {
		t.Errorf("half of the conditions took %s or more", half)
	}
}

func TestItDoesNotStartWithoutItsSocket(t *testing.T) {
	if err := serveOn(filepath.Join(t.TempDir(), "nowhere", "s")); err == nil {
		t.Error("it serves")
	}
	// What stands in the way and is not empty is not removed.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "kept"), nil, fs.FileMode(0o600)); err != nil {
		t.Fatal(err)
	}
	if err := serveOn(dir); err == nil {
		t.Error("it serves")
	}
	if _, err := os.Stat(filepath.Join(dir, "kept")); err != nil {
		t.Error(err)
	}
}
