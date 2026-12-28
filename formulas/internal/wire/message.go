package wire

import (
	"encoding/json"
	"strconv"
)

const (
	// Protocol is the version of the messages, and the only one the program takes.
	Protocol = 1
	// MaxFormulas is the most formulas of one request on limits.
	MaxFormulas = 8
	// MaxConditions is the most of one on conditions: a decision that needs more asks several.
	MaxConditions = 96
	// maxImplementation is the longest name that a side gives itself.
	maxImplementation = 64
)

// Hello is the first message of each side.
type Hello struct {
	Protocol       uint64   `json:"protocol"`
	Views          []string `json:"views"`
	Implementation string   `json:"implementation"`
}

// ParseHello reads the other side's first message.
func ParseHello(body []byte) (Hello, error) {
	fields, err := object(body, "protocol", "views", "implementation")
	if err != nil {
		return Hello{}, err
	}
	protocol, ok1 := whole(fields["protocol"])
	views, ok2 := texts(fields["views"])
	name, ok3 := fields["implementation"].(string)
	if !ok1 || !ok2 || !ok3 || len(name) == 0 || len(name) > maxImplementation {
		return Hello{}, errJSON
	}
	return Hello{protocol, views, name}, nil
}

// Request is a question on one view.
type Request struct {
	ID uint64
	// Env is the name of the view.
	Env      string
	Formulas []string
	// Input is nil for a check. Otherwise its numbers are json.Number: nothing is rounded.
	Input map[string]any
	// Keep tells that the formulas of an evaluation will be asked again.
	Keep bool
}

// ParseRequest reads a request of at most `most` formulas.
func ParseRequest(body []byte, most int) (Request, error) {
	v, err := parse(body)
	if err != nil {
		return Request{}, err
	}
	names := []string{"id", "op", "env", "formulas"}
	fields, _ := v.(map[string]any)
	evaluate := fields["op"] == "evaluate"
	if evaluate {
		names = append(names, "keep", "input")
	} else if fields["op"] != "check" {
		return Request{}, errJSON
	}
	if !has(fields, names) {
		return Request{}, errJSON
	}
	id, ok1 := whole(fields["id"])
	env, ok2 := fields["env"].(string)
	formulas, ok3 := texts(fields["formulas"])
	input, ok4 := fields["input"].(map[string]any)
	keep, ok5 := fields["keep"].(bool)
	if !ok1 || !ok2 || !ok3 || ok4 != evaluate || ok5 != evaluate || len(formulas) == 0 || len(formulas) > most {
		return Request{}, errJSON
	}
	return Request{id, env, formulas, input, keep}, nil
}

// Answer has one result for each formula, in their order.
type Answer struct {
	ID      uint64 `json:"id"`
	Results []any  `json:"results"`
}

func object(body []byte, names ...string) (map[string]any, error) {
	v, err := parse(body)
	if err != nil {
		return nil, err
	}
	fields, _ := v.(map[string]any)
	if !has(fields, names) {
		return nil, errJSON
	}
	return fields, nil
}

// has tells whether these are the names of the fields, no other and none left out.
func has(fields map[string]any, names []string) bool {
	for _, name := range names {
		if _, ok := fields[name]; !ok {
			return false
		}
	}
	return len(fields) == len(names)
}

func whole(v any) (uint64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	u, err := strconv.ParseUint(n.String(), 10, 64)
	return u, err == nil
}

func texts(v any) ([]string, bool) {
	list, ok := v.([]any)
	if !ok {
		return nil, false
	}
	all := make([]string, len(list))
	for i, v := range list {
		if all[i], ok = v.(string); !ok {
			return nil, false
		}
	}
	return all, true
}
