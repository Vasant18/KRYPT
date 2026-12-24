// Package wire is KRYPT's canonical binary encoding: fixed-width big-endian
// integers and length-prefixed byte strings, with no optional parts. Every
// value has exactly one encoding, so a decoder that reads a value and checks
// nothing is left over has also checked the input was canonical.
package wire

import (
	"encoding/binary"
	"errors"
	"fmt"
	"unicode/utf8"
)

// ErrShort is returned when the input ends inside a value.
var ErrShort = errors.New("wire: input ends early")

// Writer appends values to a buffer.
type Writer struct{ b []byte }

func (w *Writer) Bytes() []byte { return w.b }

func (w *Writer) U8(v uint8)   { w.b = append(w.b, v) }
func (w *Writer) U16(v uint16) { w.b = binary.BigEndian.AppendUint16(w.b, v) }
func (w *Writer) U32(v uint32) { w.b = binary.BigEndian.AppendUint32(w.b, v) }
func (w *Writer) U64(v uint64) { w.b = binary.BigEndian.AppendUint64(w.b, v) }
func (w *Writer) I64(v int64)  { w.U64(uint64(v)) }

func (w *Writer) Bool(v bool) {
	if v {
		w.U8(1)
	} else {
		w.U8(0)
	}
}

// Raw appends b with no length: for fixed-size fields.
func (w *Writer) Raw(b []byte) { w.b = append(w.b, b...) }

// Var appends b with a 4-byte length.
func (w *Writer) Var(b []byte) {
	w.U32(uint32(len(b)))
	w.b = append(w.b, b...)
}

func (w *Writer) String(s string) { w.Var([]byte(s)) }

// Reader takes values from the front of a buffer.
type Reader struct {
	b   []byte
	err error
}

func NewReader(b []byte) *Reader { return &Reader{b: b} }

// Err is the first error the reader met.
func (r *Reader) Err() error { return r.err }

func (r *Reader) fail(err error) {
	if r.err == nil {
		r.err = err
	}
	r.b = nil
}

// Fail records err as the reader's error unless it already has one.
func (r *Reader) Fail(err error) { r.fail(err) }

func (r *Reader) take(n int) []byte {
	if r.err != nil {
		return nil
	}
	if n < 0 || n > len(r.b) {
		r.fail(ErrShort)
		return nil
	}
	v := r.b[:n:n]
	r.b = r.b[n:]
	return v
}

func (r *Reader) U8() uint8 {
	b := r.take(1)
	if b == nil {
		return 0
	}
	return b[0]
}

func (r *Reader) U16() uint16 {
	b := r.take(2)
	if b == nil {
		return 0
	}
	return binary.BigEndian.Uint16(b)
}

func (r *Reader) U32() uint32 {
	b := r.take(4)
	if b == nil {
		return 0
	}
	return binary.BigEndian.Uint32(b)
}

func (r *Reader) U64() uint64 {
	b := r.take(8)
	if b == nil {
		return 0
	}
	return binary.BigEndian.Uint64(b)
}

func (r *Reader) I64() int64 { return int64(r.U64()) }

func (r *Reader) Bool() bool {
	switch v := r.U8(); v {
	case 0:
		return false
	case 1:
		return true
	default:
		r.fail(fmt.Errorf("wire: %d is not a bool", v))
		return false
	}
}

// Raw takes exactly n bytes.
func (r *Reader) Raw(n int) []byte { return r.take(n) }

// Var takes a length-prefixed byte string of at most max bytes.
func (r *Reader) Var(max int) []byte {
	n := r.U32()
	if r.err != nil {
		return nil
	}
	if uint64(n) > uint64(max) {
		r.fail(fmt.Errorf("wire: %d bytes is more than the %d allowed here", n, max))
		return nil
	}
	return r.take(int(n))
}

// String takes valid UTF-8 of at most max bytes.
func (r *Reader) String(max int) string {
	b := r.Var(max)
	if r.err == nil && !utf8.Valid(b) {
		r.fail(errors.New("wire: a string is not UTF-8"))
	}
	return string(b)
}

// Count takes a 4-byte item count of at most max.
func (r *Reader) Count(max int) int {
	n := r.U32()
	if r.err == nil && uint64(n) > uint64(max) {
		r.fail(fmt.Errorf("wire: %d items is more than the %d allowed here", n, max))
		return 0
	}
	return int(n)
}

// End checks the input is used up: trailing bytes make an encoding
// non-canonical.
func (r *Reader) End() error {
	if r.err == nil && len(r.b) != 0 {
		r.fail(fmt.Errorf("wire: %d bytes left over", len(r.b)))
	}
	return r.err
}
