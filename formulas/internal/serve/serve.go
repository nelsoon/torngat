// Package serve answers the API's questions over a local socket. It logs no word of a question.
package serve

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"maps"
	"net"
	"slices"
	"time"

	"github.com/nelsoon/torngat/formulas/internal/formula"
	"github.com/nelsoon/torngat/formulas/internal/wire"
)

const (
	// atOnce is how many requests are worked on at once: CONNECTIONS of crates/formula-client. A
	// request that the API gave up still runs here, so the API's count alone does not bound this.
	atOnce = 4
	// connections is how many may be open. The API has four, and those that it gave up end soon.
	connections = 16
	// within is the most time that a request has, from its last byte on. The API waits 250 ms.
	within = 200 * time.Millisecond
	// transfer is how long the first message may take, and the rest of a message once it has begun.
	transfer = time.Second
)

// Server answers with the formulas of an engine.
type Server struct {
	Engine *formula.Engine
	// Implementation is how the program names itself.
	Implementation string
	// MaxFormulas is the most formulas of a request.
	MaxFormulas int

	within  time.Duration
	working chan struct{}
}

// New makes a server with the bounds of the protocol.
func New(engine *formula.Engine, implementation string) *Server {
	return &Server{engine, implementation, wire.MaxFormulas, within, make(chan struct{}, atOnce)}
}

// Serve takes connections until the listener fails.
func (s *Server) Serve(l net.Listener) error {
	open := make(chan struct{}, connections)
	for {
		open <- struct{}{}
		c, err := l.Accept()
		if err != nil {
			return err
		}
		go func() {
			defer func() { <-open }()
			defer c.Close()
			if s.talk(c) != nil {
				log.Print("closed a connection that did not keep to the protocol")
			}
		}()
	}
}

var errProtocol = errors.New("not in the protocol")

// talk answers one request after the other. It gives an error for one that is not in the protocol,
// and none when the other side goes away.
func (s *Server) talk(c net.Conn) error {
	c.SetReadDeadline(time.Now().Add(transfer))
	body, err := read(c)
	if body == nil {
		return err
	}
	hello, err := wire.ParseHello(body)
	if err != nil {
		return err
	}
	views := slices.Sorted(maps.Keys(s.Engine.Views))
	if !send(c, wire.Hello{Protocol: wire.Protocol, Views: views, Implementation: s.Implementation}) {
		return nil
	}
	if hello.Protocol != wire.Protocol {
		return errProtocol
	}
	for {
		c.SetReadDeadline(time.Time{})
		body, err := read(c)
		if body == nil {
			return err
		}
		answer, err := s.answer(body)
		if answer == nil || !send(c, answer) {
			return err
		}
	}
}

// read gives the next body, or nil when there is none.
func read(c net.Conn) ([]byte, error) {
	size, err := wire.ReadLen(c)
	if errors.Is(err, wire.ErrFrame) {
		return nil, err
	}
	if err != nil {
		return nil, nil
	}
	c.SetReadDeadline(time.Now().Add(transfer))
	body, err := wire.ReadBody(c, size)
	if err != nil {
		return nil, nil
	}
	return body, nil
}

func send(c net.Conn, message any) bool {
	body := asJSON(message)
	if body == nil {
		return false
	}
	c.SetWriteDeadline(time.Now().Add(transfer))
	return wire.WriteFrame(c, body) == nil
}

// asJSON writes `<`, `>` and `&` as they are, where Go would take six bytes for each. nil is an error.
func asJSON(message any) []byte {
	var body bytes.Buffer
	to := json.NewEncoder(&body)
	to.SetEscapeHTML(false)
	if to.Encode(message) != nil {
		return nil
	}
	return bytes.TrimSuffix(body.Bytes(), []byte("\n"))
}

// answer gives nil for a request whose time went by before its turn came: nobody waits for it.
func (s *Server) answer(body []byte) (*wire.Answer, error) {
	ctx, cancel := context.WithTimeout(context.Background(), s.within)
	defer cancel()
	select {
	case s.working <- struct{}{}:
		defer func() { <-s.working }()
	case <-ctx.Done():
		return nil, nil
	}
	r, err := wire.ParseRequest(body, s.MaxFormulas)
	if err != nil {
		return nil, err
	}
	v := s.Engine.Views[r.Env]
	if v == nil {
		return nil, errProtocol
	}
	input, isOfView := v.Input(r.Input)
	evaluate := s.Engine.Try
	if r.Keep {
		evaluate = s.Engine.Evaluate
	}
	answer := &wire.Answer{ID: r.ID}
	for _, text := range r.Formulas {
		var result any
		switch {
		case ctx.Err() != nil:
			result = &formula.Failed{Reason: formula.TooSlow}
		case r.Input == nil:
			result = guarded(func() any { return checked(s.Engine.Check(v, text)) })
		case !isOfView:
			result = &formula.Failed{Reason: formula.Other}
		default:
			result = guarded(func() any { return evaluated(evaluate(ctx, v, text, input)) })
		}
		answer.Results = append(answer.Results, result)
	}
	return answer, nil
}

type truth struct {
	Value bool `json:"value"`
}

func checked(m formula.Measured, failed *formula.Failed) any {
	if failed != nil {
		return failed
	}
	return m
}

func evaluated(value bool, failed *formula.Failed) any {
	if failed != nil {
		return failed
	}
	return truth{value}
}

// guarded gives no answer for a formula that makes the library panic. What a panic says can repeat
// the formula or the object, so it is not logged.
func guarded(work func() any) (result any) {
	defer func() {
		if recover() != nil {
			log.Print("a formula made the library panic")
			result = &formula.Failed{Reason: formula.Other}
		}
	}()
	return work()
}
