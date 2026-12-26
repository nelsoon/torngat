package formula

import (
	"fmt"
	"maps"
	"math/big"
	"slices"
	"strings"
	"unicode/utf8"
)

// A second evaluator of the allowed part, written from the definition of the language and sharing
// no code with cel-go: its own tree, a printer that writes the fewest brackets the grammar allows,
// and the evaluation. The tests compare the two (differential_test.go).

// Values are int64, string, bool, moment, []any and map[string]any; an evalError is no value.
type evalError string

// node is a part of a formula. Its op is int, string, bool, time, name, list, not, neg, cond, or, and, an
// operator as it is written, index, field, has, size, contains, startsWith, endsWith, all or exists.
type node struct {
	op    string
	n     int64
	s     string
	b     bool
	parts []*node
	// form is how it is written, where there is a choice
	form int
}

func part(op string, parts ...*node) *node { return &node{op: op, parts: parts} }

var levels = map[string]int{"cond": 1, "or": 2, "and": 3, "==": 4, "!=": 4, "<": 4, "<=": 4, ">": 4,
	">=": 4, "in": 4, "+": 5, "-": 5, "*": 6, "/": 6, "%": 6, "not": 7, "neg": 7}

func (n *node) level() int {
	if l, ok := levels[n.op]; ok {
		return l
	}
	if n.op == "int" && n.n < 0 {
		return 7
	}
	return 8
}

// at writes a part, in brackets when it binds less than `least`.
func (n *node) at(least int) string {
	if n.level() < least {
		return "(" + n.String() + ")"
	}
	return n.String()
}

func quote(s string, form int) string {
	mark := '\''
	if form%2 == 1 {
		mark = '"'
	}
	var b strings.Builder
	b.WriteRune(mark)
	for _, r := range s {
		switch {
		case r == mark || r == '\\':
			b.WriteRune('\\')
			b.WriteRune(r)
		case r == '\n':
			b.WriteString(`\n`)
		case r > 0xffff && form < 2:
			fmt.Fprintf(&b, `\U%08x`, r)
		case r > 0x7e && r <= 0xffff && form < 2:
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteRune(mark)
	return b.String()
}

func (n *node) String() string {
	p := n.parts
	switch n.op {
	case "int":
		return fmt.Sprint(n.n)
	case "string":
		return quote(n.s, n.form)
	case "bool":
		return fmt.Sprint(n.b)
	case "time":
		return "timestamp(" + quote(n.s, n.form) + ")"
	case "name":
		return n.s
	case "list":
		var all []string
		for _, e := range p {
			all = append(all, e.String())
		}
		return "[" + strings.Join(all, ", ") + "]"
	case "not":
		return "!" + p[0].at(8)
	case "neg":
		return "-" + p[0].at(8)
	case "cond":
		return p[0].at(2) + " ? " + p[1].at(2) + " : " + p[2].at(1)
	case "or":
		return p[0].at(2) + " || " + p[1].at(3)
	case "and":
		return p[0].at(3) + " && " + p[1].at(4)
	case "index":
		return p[0].at(8) + "[" + p[1].String() + "]"
	case "field":
		return p[0].at(8) + "." + n.s
	case "has":
		return "has(" + p[0].at(8) + "." + n.s + ")"
	case "size":
		if n.form%2 == 0 {
			return "size(" + p[0].String() + ")"
		}
		return p[0].at(8) + ".size()"
	case "contains", "startsWith", "endsWith":
		return p[0].at(8) + "." + n.op + "(" + p[1].String() + ")"
	case "all", "exists":
		return p[0].at(8) + "." + n.op + "(" + n.s + ", " + p[1].String() + ")"
	}
	l := n.level()
	return p[0].at(l) + " " + n.op + " " + p[1].at(l+1)
}

// second evaluates. With a bug planted it is wrong in one way, so that a test can show that the
// comparison finds it.
type second struct {
	bug string
}

// moment is a time: the seconds since the first day of year 0 in UTC, and the nanoseconds in the second.
type moment [2]int64

// momentOf reads a time that is written right: yyyy-mm-ddThh:mm:ss, a fraction, and Z or an offset.
func momentOf(text string) moment {
	digits := func(s string) (n int64) {
		for _, d := range s {
			n = 10*n + int64(d-'0')
		}
		return n
	}
	year, month, day := digits(text[:4]), digits(text[5:7]), digits(text[8:10])
	days := day - 1
	leap := func(y int64) bool { return y%4 == 0 && (y%100 != 0 || y%400 == 0) }
	for y := range year {
		days += 365
		if leap(y) {
			days++
		}
	}
	for m := range month - 1 {
		days += []int64{31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31}[m]
		if m == 1 && leap(year) {
			days++
		}
	}
	seconds := ((days*24+digits(text[11:13]))*60+digits(text[14:16]))*60 + digits(text[17:19])
	rest, nanos := text[19:], int64(0)
	if rest[0] == '.' {
		end := strings.IndexAny(rest, "Z+-")
		nanos = digits((rest[1:end] + "000000000")[:9])
		rest = rest[end:]
	}
	if rest != "Z" {
		offset := (digits(rest[1:3])*60 + digits(rest[4:6])) * 60
		if rest[0] == '-' {
			offset = -offset
		}
		seconds -= offset
	}
	return moment{seconds, nanos}
}

func isError(v any) bool { _, ok := v.(evalError); return ok }

func (s second) eval(n *node, names map[string]any) any {
	p := n.parts
	switch n.op {
	case "int":
		return n.n
	case "string":
		return n.s
	case "bool":
		return n.b
	case "name":
		return names[n.s]
	case "time":
		if s.bug == "offset" {
			return momentOf(n.s[:19] + "Z")
		}
		return momentOf(n.s)
	case "list":
		list := []any{}
		for _, e := range p {
			v := s.eval(e, names)
			if isError(v) {
				return v
			}
			list = append(list, v)
		}
		return list
	case "and":
		return s.both(s.eval(p[0], names), s.eval(p[1], names), false)
	case "or":
		return s.both(s.eval(p[0], names), s.eval(p[1], names), true)
	case "cond":
		c := s.eval(p[0], names)
		if isError(c) {
			return c
		}
		if c == true {
			return s.eval(p[1], names)
		}
		return s.eval(p[2], names)
	case "all", "exists":
		return s.loop(n, names)
	}
	// The rest is strict: an error in an operand is the answer.
	var v [2]any
	for i, e := range p {
		if v[i] = s.eval(e, names); isError(v[i]) {
			return v[i]
		}
	}
	return s.strict(n, v[0], v[1])
}

// both is && (settled by false) and || (settled by true), of either side: what settles it wins over
// an error.
func (s second) both(a, b any, settles bool) any {
	if s.bug == "and" && isError(a) {
		return a
	}
	if a == settles || b == settles {
		return settles
	}
	if isError(a) {
		return a
	}
	if isError(b) {
		return b
	}
	return !settles
}

func (s second) loop(n *node, names map[string]any) any {
	over := s.eval(n.parts[0], names)
	if isError(over) {
		return over
	}
	var items []any
	switch over := over.(type) {
	case []any:
		items = over
	case map[string]any:
		for key := range over {
			items = append(items, key)
		}
	}
	settles := n.op == "exists"
	so := any(!settles)
	for _, item := range items {
		inside := maps.Clone(names)
		inside[n.s] = item
		so = s.both(so, s.eval(n.parts[1], inside), settles)
	}
	return so
}

func equal(a, b any) bool {
	switch a := a.(type) {
	case []any:
		return slices.EqualFunc(a, b.([]any), equal)
	case map[string]any:
		return maps.EqualFunc(a, b.(map[string]any), equal)
	}
	return a == b
}

func order(a, b any) int {
	switch a := a.(type) {
	case int64:
		return big.NewInt(a).Cmp(big.NewInt(b.(int64)))
	case string:
		return slices.Compare([]rune(a), []rune(b.(string))) // by code point
	case moment:
		other := b.(moment)
		return slices.Compare(a[:], other[:])
	}
	switch {
	case a == b:
		return 0
	case b == true:
		return -1
	}
	return 1
}

func (s second) strict(n *node, a, b any) any {
	switch n.op {
	case "not":
		return a == false
	case "neg":
		return fits(new(big.Int).Neg(big.NewInt(a.(int64))))
	case "==":
		return equal(a, b)
	case "!=":
		return !equal(a, b)
	case "<":
		return order(a, b) < 0
	case "<=":
		return order(a, b) <= 0
	case ">":
		return order(a, b) > 0
	case ">=":
		return order(a, b) >= 0
	case "in":
		if keys, ok := b.(map[string]any); ok {
			_, ok = keys[a.(string)]
			return ok
		}
		return slices.ContainsFunc(b.([]any), func(e any) bool { return equal(a, e) })
	case "index":
		if list, ok := a.([]any); ok {
			if i := b.(int64); i >= 0 && i < int64(len(list)) {
				return list[i]
			}
			return evalError("index")
		}
		return under(a, b.(string))
	case "field":
		return under(a, n.s)
	case "has":
		_, ok := a.(map[string]any)[n.s]
		return ok
	case "size":
		switch a := a.(type) {
		case string:
			return int64(utf8.RuneCountInString(a))
		case []any:
			return int64(len(a))
		}
		return int64(len(a.(map[string]any)))
	case "contains":
		x, y := a.(string), b.(string)
		for i := 0; i+len(y) <= len(x); i++ {
			if x[i:i+len(y)] == y {
				return true
			}
		}
		return false
	case "startsWith":
		x, y := a.(string), b.(string)
		return len(x) >= len(y) && x[:len(y)] == y
	case "endsWith":
		x, y := a.(string), b.(string)
		return len(x) >= len(y) && x[len(x)-len(y):] == y
	}
	return s.count(n.op, a, b)
}

func under(m any, name string) any {
	if v, ok := m.(map[string]any)[name]; ok {
		return v
	}
	return evalError("key")
}

func (s second) count(op string, a, b any) any {
	if text, ok := a.(string); ok {
		return text + b.(string)
	}
	x, y, out := big.NewInt(a.(int64)), big.NewInt(b.(int64)), new(big.Int)
	switch op {
	case "+":
		return fits(out.Add(x, y))
	case "-":
		return fits(out.Sub(x, y))
	case "*":
		return fits(out.Mul(x, y))
	}
	if y.Sign() == 0 {
		return evalError("zero")
	}
	quotient := fits(out.Quo(x, y)) // towards zero
	if op == "/" || isError(quotient) {
		// The language does not say it of %, but cel-go does: the smallest number % -1 is an
		// overflow, as / is. The vectors have it.
		return quotient
	}
	if s.bug == "modulo" {
		return fits(out.Mod(x, y))
	}
	return fits(out.Rem(x, y))
}

func fits(n *big.Int) any {
	if !n.IsInt64() {
		return evalError("overflow")
	}
	return n.Int64()
}
