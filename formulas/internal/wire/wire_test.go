package wire

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestAFrameKnownAnswer(t *testing.T) {
	var out bytes.Buffer
	if err := WriteFrame(&out, []byte("{}")); err != nil || out.String() != "\x00\x00\x00\x02{}" {
		t.Fatalf("%q, %v", out.String(), err)
	}
	size, err := ReadLen(&out)
	body, err2 := ReadBody(&out, size)
	if err != nil || err2 != nil || string(body) != "{}" {
		t.Fatalf("%q, %v, %v", body, err, err2)
	}
}

func TestAFrameOverTheBoundIsRefusedBeforeItsBody(t *testing.T) {
	for _, size := range []uint32{MaxFrame + 1, 1 << 31, 1<<32 - 1} {
		if _, err := ReadLen(bytes.NewReader(binary.BigEndian.AppendUint32(nil, size))); !errors.Is(err, ErrFrame) {
			t.Errorf("%d: %v", size, err)
		}
	}
	if size, err := ReadLen(bytes.NewReader([]byte{0, 3, 0, 0})); err != nil || size != MaxFrame {
		t.Errorf("%d, %v", size, err)
	}
	var out bytes.Buffer
	if err := WriteFrame(&out, make([]byte, MaxFrame+1)); err == nil || out.Len() != 0 {
		t.Errorf("%d bytes written, %v", out.Len(), err)
	}
	if _, err := ReadLen(strings.NewReader("\x00\x00")); err == nil {
		t.Error("a length cut short is taken")
	}
	if _, err := ReadBody(strings.NewReader("{}"), 5); err == nil {
		t.Error("a body cut short is taken")
	}
}

func TestMessagesAreTakenOnlyAsTheVersionWritesThem(t *testing.T) {
	hello, err := ParseHello([]byte(`{"protocol":1,"views":["limit/instance/1"],"implementation":"torngat 0.1.0"}`))
	if err != nil || !reflect.DeepEqual(hello, Hello{1, []string{"limit/instance/1"}, "torngat 0.1.0"}) {
		t.Fatalf("%+v, %v", hello, err)
	}
	for _, bad := range []string{
		``, `null`, `[]`, `{}`,
		`{"protocol":1,"views":[],"implementation":""}`,
		`{"protocol":1,"views":[],"implementation":"` + strings.Repeat("x", 65) + `"}`,
		`{"protocol":"1","views":[],"implementation":"x"}`,
		`{"protocol":1.0,"views":[],"implementation":"x"}`,
		`{"protocol":1,"views":[1],"implementation":"x"}`,
		`{"protocol":1,"views":null,"implementation":"x"}`,
		`{"protocol":1,"views":[],"implementation":"x","more":1}`,
		`{"protocol":1,"views":[],"implementation":"x"} {}`,
		`{"protocol":1,"protocol":1,"views":[],"implementation":"x"}`,
	} {
		if _, err := ParseHello([]byte(bad)); err == nil {
			t.Errorf("%s is taken", bad)
		}
	}

	r, err := ParseRequest([]byte(`{"id":18446744073709551615,"op":"check","env":"limit/instance/1","formulas":["a","b"]}`), 8)
	if err != nil || !reflect.DeepEqual(r, Request{1<<64 - 1, "limit/instance/1", []string{"a", "b"}, nil, false}) {
		t.Fatalf("%+v, %v", r, err)
	}
	for _, keep := range []bool{true, false} {
		body := fmt.Sprintf(`{"id":2,"op":"evaluate","env":"e","formulas":["a"],"keep":%t,"input":{}}`, keep)
		r, err = ParseRequest([]byte(body), 8)
		if err != nil || r.Input == nil || r.Keep != keep {
			t.Fatalf("%+v, %v", r, err)
		}
	}
	nine := strings.Repeat(`"a",`, 8) + `"a"`
	for _, bad := range []string{
		``, `null`, `[1,"check","e",["a"]]`,
		`{"id":1,"op":"check","env":"e"}`,
		`{"id":1,"op":"run","env":"e","formulas":["a"]}`,
		`{"id":1,"op":"check","env":"e","formulas":[]}`,
		`{"id":1,"op":"check","env":"e","formulas":[` + nine + `]}`,
		`{"id":1,"op":"check","env":"e","formulas":"a"}`,
		`{"id":1,"op":"check","env":"e","formulas":["a",null]}`,
		`{"id":1,"op":"check","env":1,"formulas":["a"]}`,
		`{"id":-1,"op":"check","env":"e","formulas":["a"]}`,
		`{"id":18446744073709551616,"op":"check","env":"e","formulas":["a"]}`,
		`{"id":1,"op":"check","env":"e","formulas":["a"],"input":{}}`,
		`{"id":1,"op":"check","env":"e","formulas":["a"],"keep":true}`,
		`{"id":1,"op":"evaluate","env":"e","formulas":["a"],"keep":true}`,
		`{"id":1,"op":"evaluate","env":"e","formulas":["a"],"input":{}}`,
		`{"id":1,"op":"evaluate","env":"e","formulas":["a"],"keep":null,"input":{}}`,
		`{"id":1,"op":"evaluate","env":"e","formulas":["a"],"keep":1,"input":{}}`,
		`{"id":1,"op":"evaluate","env":"e","formulas":["a"],"keep":true,"input":null}`,
		`{"id":1,"op":"evaluate","env":"e","formulas":["a"],"keep":true,"input":[]}`,
		`{"id":1,"op":"evaluate","env":"e","formulas":["a"],"keep":true,"input":{"a":1,"a":2}}`,
		`{"id":1,"op":"evaluate","env":"e","formulas":["a"],"keep":true,"input":{"a":{"b":1,"b":2}}}`,
		`{"ID":1,"op":"check","env":"e","formulas":["a"]}`,
		`{"id":1,"op":"check","op":"check","env":"e","formulas":["a"]}`,
		`{"id":1,"op":"check","env":"e","formulas":["a"],}`,
		`{"id":1,"op":"check","env":"e","formulas":["a"]}{}`,
		"{\"id\":1,\"op\":\"check\",\"env\":\"\xff\",\"formulas\":[\"a\"]}",
		`{"id":1,"op":"evaluate","env":"e","formulas":["a"],"keep":true,"input":{"a":` + strings.Repeat("[", 20) + strings.Repeat("]", 20) + `}}`,
		strings.Repeat("[", MaxFrame),
	} {
		if _, err := ParseRequest([]byte(bad), MaxFormulas); err == nil {
			t.Errorf("%.120s is taken", bad)
		}
	}
}
