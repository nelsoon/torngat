// Package wire is the program's side of the protocol of crates/formula-client: frames, and the
// messages in them. It takes a message only as that version writes it.
package wire

import (
	"encoding/binary"
	"errors"
	"io"
)

// MaxFrame is the largest body either side sends or accepts.
const MaxFrame = 192 * 1024

// ErrFrame is a frame over the bound.
var ErrFrame = errors.New("a frame over the bound")

// ReadLen reads the length of the next body and refuses one over the bound.
func ReadLen(r io.Reader) (int, error) {
	var n [4]byte
	if _, err := io.ReadFull(r, n[:]); err != nil {
		return 0, err
	}
	size := binary.BigEndian.Uint32(n[:])
	if size > MaxFrame {
		return 0, ErrFrame
	}
	return int(size), nil
}

// ReadBody reads a body of that many bytes. One cut short is an error.
func ReadBody(r io.Reader, size int) ([]byte, error) {
	body := make([]byte, size)
	_, err := io.ReadFull(r, body)
	return body, err
}

// WriteFrame writes a body with its length before it.
func WriteFrame(w io.Writer, body []byte) error {
	if len(body) > MaxFrame {
		return ErrFrame
	}
	frame := binary.BigEndian.AppendUint32(make([]byte, 0, 4+len(body)), uint32(len(body)))
	_, err := w.Write(append(frame, body...))
	return err
}
