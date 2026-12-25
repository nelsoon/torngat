package wire

import (
	"bytes"
	"encoding/json"
	"errors"
	"unicode/utf8"
)

// maxDepth is more than any message or view nests.
const maxDepth = 16

var errJSON = errors.New("not a message")

// parse reads one JSON value into map[string]any, []any, string, bool, json.Number or nil. Unlike
// json.Unmarshal into a struct it tells apart names that differ in case, and refuses a name given
// twice and bytes that are no UTF-8.
func parse(body []byte) (any, error) {
	if !utf8.Valid(body) || !json.Valid(body) {
		return nil, errJSON
	}
	d := json.NewDecoder(bytes.NewReader(body))
	d.UseNumber()
	return value(d, maxDepth)
}

func value(d *json.Decoder, depth int) (any, error) {
	token, err := d.Token()
	if err != nil {
		return nil, errJSON
	}
	open, ok := token.(json.Delim)
	if !ok {
		return token, nil
	}
	if depth == 0 {
		return nil, errJSON
	}
	if open == '[' {
		list := []any{}
		for d.More() {
			v, err := value(d, depth-1)
			if err != nil {
				return nil, err
			}
			list = append(list, v)
		}
		_, err = d.Token()
		return list, err
	}
	fields := map[string]any{}
	for d.More() {
		token, err := d.Token()
		name, ok := token.(string)
		if err != nil || !ok {
			return nil, errJSON
		}
		if _, twice := fields[name]; twice {
			return nil, errJSON
		}
		if fields[name], err = value(d, depth-1); err != nil {
			return nil, err
		}
	}
	_, err = d.Token()
	return fields, err
}
