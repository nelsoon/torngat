package formula

import (
	"context"
	"runtime"
	"strings"
	"testing"
	"time"

	"cel.dev/cel-go/cel"
)

func times(s string, n int) string { return strings.Repeat(s, n) }

// The most costly formulas that the check lets through, some of them of parts whose price cel-go does
// not count (the size of a text, a comparison), on an object as large as a request can hold. Each ends
// at about its time, and what it takes of memory while it runs is small: a text cannot be doubled
// over and over, as no loop keeps a value and no part gives a list back.
func TestTheMostCostlyFormulasEndInTimeAndMemory(t *testing.T) {
	v, input := wide(t, 2_000)
	var slowest time.Duration
	var most uint64
	for name, text := range map[string]string{
		"size of a text":     "many.all(n, size(big) > 0" + times(" && size(big) > 0", 30) + ")",
		"size without loop":  "size(big) > 0" + times(" && size(big) > 0", 50),
		"joined":             "size(big" + times(" + big", 29) + ") > 0",
		"joined in a loop":   "many.all(n, size(big" + times(" + big", 20) + ") > 0)",
		"joined and doubled": "[big + big].all(a, [a + a + a + a].size() == 1 && size(a + a + a + a) > 0)",
		"found in a text":    "many.all(n, !(big.contains('" + times("a", 700) + "b')" + times(" || big.contains('ab')", 10) + "))",
		"compared":           "many.all(n, big + 'a' < big + 'b'" + times(" && big + 'b' < big + 'c'", 15) + ")",
		"lists compared":     "many.all(n, many == many" + times(" && many == many", 30) + ")",
		"looked for":         "many.all(n, n in many" + times(" && !(-1 in many)", 25) + ")",
		"lists of lists":     "many.all(n, size([" + times("many, ", 100) + "[]]) > 0)",
		"many small steps":   "many.all(n, n + n * n - n / 1 % 7 >= 0" + times(" && n < 100", 25) + ")",
	} {
		m, f := v.make(text)
		if f != nil {
			t.Errorf("%s: refused: %s", name, f.Reason)
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), Within)
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		start := time.Now()
		out, failed := m.run(ctx, input)
		took := time.Since(start)
		runtime.ReadMemStats(&after)
		cancel()
		if failed != nil && failed.Reason != TooSlow && failed.Reason != TooComplex {
			t.Errorf("%s: %+v", name, failed)
		}
		memory := after.TotalAlloc - before.TotalAlloc
		slowest, most = max(slowest, took), max(most, memory)
		t.Logf("%-20s %-8s %4d KiB, answers: %t", name, took.Round(100*time.Microsecond), memory>>10, failed == nil && out != nil)
	}
	// Far more than here, for a machine that has much else to do.
	if slowest > 10*Within {
		t.Errorf("one took %s", slowest)
	}
	// All that it asked for, also what was free again before the end.
	if most > 32<<20 {
		t.Errorf("one took %d MiB", most>>20)
	}
}

// The check cannot be stopped by the time, so the bounds of a formula must keep it short.
func TestTheCheckOfTheWorstFormulasIsShort(t *testing.T) {
	v := views(t)["limit/instance/1"]
	fill := func(open, end string) string { return times(open, 1000/len(open)) + end }
	for _, text := range []string{
		fill("(", ""), fill("[", ""), fill("!", "true"), fill("!(", "true"), fill("-", "1"), fill("[[],", ""), fill("a ) ' ] ? ", ""),
		fill("true?true:", "true"), fill("a.", "a"), fill("a[", ""), fill("x(1,", ""), fill("'a' ", ""), fill(",", ""), fill("{1:", ""),
		fill("true&&", "true"), fill("true||1/", "0"), fill("[].all(a,", ""), fill("1+", "1"), fill("`", ""), fill("`//`.", "a"),
		times("[", 30) + times("]", 30) + " == " + times("[", 30) + times("]", 30),
		"[" + times("[],", 200) + "[]] == []",
		"[" + times("[[[[]]]],", 24) + "[]] == []",
		times("[", 23) + times("1, 2], ", 22) + "3] == []",
		times("resource.spec.disks.all(d, true) && ", 25) + "true",
		"[" + times("resource, ", 90) + "old].size() == 1",
		"!!(!!!!!!(!!!!(((((!!(!!(!!!!((" + times("!!(!!!!!!(!!!!(((((!!(!!(!!!!((", 30),
	} {
		best := time.Hour
		var failed *Failed
		for range 3 {
			start := time.Now()
			_, failed = v.make(text)
			best = min(best, time.Since(start))
		}
		t.Logf("%-8s %v %.40s", best.Round(10*time.Microsecond), failed == nil, text)
		if best > Within {
			t.Errorf("%.40s: %s", text, best)
		}
	}
}

// Where a token is missing, the parser drops the one it finds and goes on, which its limit of repairs
// does not count. So in a text that is no CEL it can nest deeper than brackets that close each other,
// which is how the API's scan counts. These are as many as the scan lets through (128 of what it
// counts, at most 1,024 bytes). The program has a bound of its own on the depth; without it the parser
// goes no deeper than the scan's count of brackets.
func TestATextThatTheParserRepairsIsRefusedAtOnce(t *testing.T) {
	v := views(t)["limit/instance/1"]
	const operators, longest = 128, 1024
	deepest, err := v.env.Extend(cel.ParserRecursionLimit(operators + 1))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		piece   string
		counted int
	}{
		{"[)", 1}, {"(]", 1}, {"{)", 1}, {"[}", 1}, {"a[)", 1}, {"[a)", 1}, {"(a]", 1}, {"a(]", 1}, {"[true)", 1},
		{"[)[]", 2}, {"(!]", 2}, {"[-)", 2}, {"(a?):", 3}, {"(a?b):", 3}, {"a?(b:)", 3}, {"[a,)", 2}, {"{a:)", 2},
	} {
		text := times(c.piece, operators/c.counted)
		// The same with spaces up to the longest.
		wide := times(c.piece+times(" ", longest/(operators/c.counted)-len(c.piece)), operators/c.counted)
		for _, text := range []string{text, text + "1", wide} {
			if len(text) > longest {
				t.Fatalf("%q is longer than the scan lets through", c.piece)
			}
			best := time.Hour
			var memory uint64
			for range 3 {
				var before, after runtime.MemStats
				runtime.ReadMemStats(&before)
				start := time.Now()
				_, failed := v.make(text)
				best = min(best, time.Since(start))
				runtime.ReadMemStats(&after)
				memory = after.TotalAlloc - before.TotalAlloc
				if failed == nil || failed.Reason != Syntax && failed.Reason != TooComplex {
					t.Errorf("%q: %+v", c.piece, failed)
				}
			}
			start := time.Now()
			_, issues := deepest.Parse(text)
			unbounded := time.Since(start)
			if issues.Err() == nil || strings.Contains(issues.Err().Error(), "recursion limit") {
				t.Errorf("%q: deeper than the scan's count, or no error: %v", c.piece, issues.Err())
			}
			t.Logf("%-8q %4d bytes: %s, %d KiB; without our bound %s", c.piece, len(text), best.Round(10*time.Microsecond), memory>>10, unbounded.Round(10*time.Microsecond))
			if best > Within {
				t.Errorf("%q: %s", c.piece, best)
			}
			if memory > 8<<20 {
				t.Errorf("%q: %d MiB", c.piece, memory>>20)
			}
		}
	}
}
