// scancheck compares the plain scan that the API does on a formula before any parser gets it
// (api/src/custom_constraint.rs) with CEL's own reader: no text that the scan lets through has brackets
// nested deeper, or more operators, separators and opened brackets, than the scan's bounds. It makes
// texts of the pieces that the two could read otherwise. scripts/formulas-check.sh runs it; it is no
// part of the program.
//
//	scancheck SCAN COUNT [SEED]
//
// SCAN is the program made of api/examples/scan.rs.
package main

import (
	"fmt"
	"log"
	"math/rand/v2"
	"os"
	"os/exec"
	"strconv"
	"strings"

	"cel.dev/cel-go/parser/gen"
	"github.com/antlr4-go/antlr/v4"
)

// The bounds of the scan.
const (
	maxNesting   = 24
	maxOperators = 128
)

var (
	pieces = []string{
		"'", "\"", "'''", "\"\"\"", "`", "\\", "\\'", "\\\"", "\\\\", "\\q", "\\n", "\\u0027", "\\x27",
		"r'", "b'", "br\"", "R'", "rb'", "//", "/", "\n", "\t", " ", "\f", "\u0085", "\u2028", "\u200b",
		"é", "𝄞", "in", "in[", "1in", "1", "0x1f", "0xin", "1u", "1e5", "1.e5", ".5", "1.5", "a", "ain",
		"in_", "_", "null", "true", "(", "[", "{", ")", "]", "}", ".", ",", ":", "?", "!", "-", "+", "*",
		"%", "=", "==", "!=", "<=", "<", "&&", "&", "||", "|", ";", "#", "$", "@",
	}
	brackets = []string{"()", "[]", "{}"}
	counted  = []string{"+", " in 1", "!", "a.", ",", "&&", "1?"}
)

func pick[T any](r *rand.Rand, of []T) T { return of[r.IntN(len(of))] }

// text puts pieces together around a run of what is counted that is close to a bound, so that a text
// that is read otherwise is over it.
func text(r *rand.Rand) string {
	var b strings.Builder
	some := func(most int) {
		for range r.IntN(most) {
			b.WriteString(pick(r, pieces))
		}
	}
	some(10)
	if r.IntN(3) > 0 {
		of, n := pick(r, brackets), pick(r, []int{20, 24, 25, 40})
		b.WriteString(strings.Repeat(of[:1], n) + "1")
		some(4)
		b.WriteString(strings.Repeat(of[1:], n))
	} else {
		b.WriteString(strings.Repeat(pick(r, counted), pick(r, []int{100, 126, 128, 129, 140})))
	}
	some(8)
	return b.String()
}

// count is how CEL reads a text: how deep its brackets nest and how many of its tokens are counted.
func count(text string) (nesting, operators int) {
	lexer := gen.NewCELLexer(antlr.NewInputStream(text))
	lexer.RemoveErrorListeners()
	depth := 0
	for {
		switch lexer.NextToken().GetTokenType() {
		case antlr.TokenEOF:
			return nesting, operators
		case gen.CELLexerLPAREN, gen.CELLexerLBRACKET, gen.CELLexerLBRACE:
			depth++
			nesting = max(nesting, depth)
			operators++
		case gen.CELLexerRPAREN, gen.CELLexerRPRACKET, gen.CELLexerRBRACE:
			depth--
		case gen.CELLexerCEL_TRUE, gen.CELLexerCEL_FALSE, gen.CELLexerNUL, gen.CELLexerWHITESPACE,
			gen.CELLexerCOMMENT, gen.CELLexerNUM_FLOAT, gen.CELLexerNUM_INT, gen.CELLexerNUM_UINT,
			gen.CELLexerSTRING, gen.CELLexerBYTES, gen.CELLexerIDENTIFIER, gen.CELLexerESC_IDENTIFIER:
		default:
			operators++
		}
	}
}

func main() {
	log.SetFlags(0)
	if len(os.Args) < 3 {
		log.Fatal("usage: scancheck SCAN COUNT [SEED]")
	}
	seed := rand.Uint64()
	n, err := strconv.Atoi(os.Args[2])
	if err == nil && len(os.Args) > 3 {
		seed, err = strconv.ParseUint(os.Args[3], 10, 64)
	}
	if err != nil {
		log.Fatal(err)
	}
	r := rand.New(rand.NewPCG(seed, 0))
	texts := make([]string, n)
	for i := range texts {
		texts[i] = text(r)
	}
	scan := exec.Command(os.Args[1])
	scan.Stdin = strings.NewReader(strings.Join(texts, "\x00") + "\x00")
	scan.Stderr = os.Stderr
	out, err := scan.Output()
	if err != nil {
		log.Fatal(err)
	}
	said := strings.Fields(string(out))
	if len(said) != n {
		log.Fatalf("%d answers for %d texts", len(said), n)
	}
	passed, near, wrong := 0, 0, 0
	for i, t := range texts {
		if said[i] != "1" {
			continue
		}
		passed++
		nesting, operators := count(t)
		if nesting >= maxNesting-4 || operators >= maxOperators-28 {
			near++
		}
		if nesting > maxNesting || operators > maxOperators {
			wrong++
			if wrong <= 5 {
				log.Printf("the scan lets through %d levels and %d operators: %q", nesting, operators, t)
			}
		}
	}
	fmt.Printf("scancheck: seed %d: %d texts, %d let through, %d of them near a bound, %d over one\n",
		seed, n, passed, near, wrong)
	// Too few near a bound would show nothing.
	if wrong > 0 || near < n/200 {
		os.Exit(1)
	}
}
