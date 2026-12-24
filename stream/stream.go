// Package stream encrypts a byte stream in 64 KiB segments with AES-256-GCM,
// in the STREAM construction: segment i's nonce is a random prefix, i, and a
// flag set only on the last segment. A reader therefore notices segments
// that were reordered, dropped, repeated or cut off at the end, and gives
// out a segment's plaintext only once its tag has checked.
package stream

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
)

const (
	// SegmentSize is the plaintext length of every segment but the last.
	SegmentSize = 64 << 10
	tagSize     = 16
	prefixSize  = 7
	version     = 1
	// HeaderSize is the version byte and the nonce prefix.
	HeaderSize  = 1 + prefixSize
	maxSegments = 1 << 32
)

// segmentSize is SegmentSize; this package's tests shrink it to cover many
// segments cheaply.
var segmentSize = SegmentSize

var (
	// ErrAuth is returned when a segment does not open: the key or binding
	// is wrong, or the stream was changed.
	ErrAuth = errors.New("stream: a segment does not open")
	// ErrTruncated is returned when the stream ends before its last segment.
	ErrTruncated = errors.New("stream: the stream ends before its last segment")
	errTooLong   = errors.New("stream: more segments than a stream may have")
)

func newAEAD(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, errors.New("stream: the key must be 32 bytes")
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func nonce(prefix []byte, i uint64, last bool) []byte {
	n := make([]byte, 12)
	copy(n, prefix)
	binary.BigEndian.PutUint32(n[prefixSize:], uint32(i))
	if last {
		n[11] = 1
	}
	return n
}

func aad(bind []byte) []byte {
	return append([]byte("KRYPT segment v1\x00"), bind...)
}

// EncryptedSize is the stream length for plain bytes of plaintext.
func EncryptedSize(plain int64) int64 {
	segs := plain / SegmentSize
	if plain%SegmentSize != 0 || plain == 0 {
		segs++
	}
	return HeaderSize + plain + segs*tagSize
}

// Writer encrypts what is written to it. Close seals the last segment, and
// must be called.
type Writer struct {
	seg    int
	w      io.Writer
	gcm    cipher.AEAD
	prefix []byte
	aad    []byte
	buf    []byte
	i      uint64
	out    []byte
	closed bool
}

// NewWriter writes the header to w and returns a Writer. bind is what the
// stream belongs to (its backup and file); a reader must give the same.
func NewWriter(w io.Writer, key, bind []byte) (*Writer, error) {
	gcm, err := newAEAD(key)
	if err != nil {
		return nil, err
	}
	prefix := make([]byte, prefixSize)
	if _, err := io.ReadFull(rand.Reader, prefix); err != nil {
		return nil, err
	}
	if _, err := w.Write(append([]byte{version}, prefix...)); err != nil {
		return nil, err
	}
	return &Writer{seg: segmentSize, w: w, gcm: gcm, prefix: prefix, aad: aad(bind), buf: make([]byte, 0, segmentSize)}, nil
}

func (s *Writer) seal(last bool) error {
	if s.i >= maxSegments {
		return errTooLong
	}
	s.out = s.gcm.Seal(s.out[:0], nonce(s.prefix, s.i, last), s.buf, s.aad)
	s.i++
	s.buf = s.buf[:0]
	_, err := s.w.Write(s.out)
	return err
}

func (s *Writer) Write(p []byte) (int, error) {
	if s.closed {
		return 0, errors.New("stream: write after close")
	}
	n := 0
	for len(p) > 0 {
		// A full segment is sealed only when more data follows it, so the
		// last segment is always the one Close seals.
		if len(s.buf) == s.seg {
			if err := s.seal(false); err != nil {
				return n, err
			}
		}
		k := copy(s.buf[len(s.buf):s.seg], p)
		s.buf = s.buf[:len(s.buf)+k]
		p = p[k:]
		n += k
	}
	return n, nil
}

// Close seals the last segment. It does not close the underlying writer.
func (s *Writer) Close() error {
	if s.closed {
		return nil
	}
	s.closed = true
	return s.seal(true)
}

// Reader decrypts a stream.
type Reader struct {
	seg    int
	r      io.Reader
	gcm    cipher.AEAD
	prefix []byte
	aad    []byte
	i      uint64
	in     []byte
	pbuf   []byte
	plain  []byte
	done   bool
	err    error
}

// NewReader reads the header from r.
func NewReader(r io.Reader, key, bind []byte) (*Reader, error) {
	gcm, err := newAEAD(key)
	if err != nil {
		return nil, err
	}
	h := make([]byte, HeaderSize)
	if _, err := io.ReadFull(r, h); err != nil {
		return nil, ErrTruncated
	}
	if h[0] != version {
		return nil, errors.New("stream: unknown version")
	}
	return &Reader{seg: segmentSize, r: r, gcm: gcm, prefix: h[1:], aad: aad(bind),
		in: make([]byte, 0, segmentSize+tagSize+1), pbuf: make([]byte, 0, segmentSize)}, nil
}

// next reads and opens one segment. It reads one byte past a full segment to
// learn whether it is the last.
func (s *Reader) next() error {
	if s.i >= maxSegments {
		return errTooLong
	}
	want := s.seg + tagSize + 1
	n, err := io.ReadFull(s.r, s.in[len(s.in):want])
	s.in = s.in[:len(s.in)+n]
	last := false
	switch {
	case err == nil:
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		last = true
	default:
		return err
	}
	seg := s.in
	if !last {
		seg = s.in[:s.seg+tagSize]
	}
	if len(seg) < tagSize {
		return ErrTruncated
	}
	plain, err := s.gcm.Open(s.pbuf[:0], nonce(s.prefix, s.i, last), seg, s.aad)
	if err != nil {
		// A full segment that would not open as the last one may be a stream
		// cut off after it: say so rather than "changed".
		if last && len(seg) == s.seg+tagSize {
			if _, e := s.gcm.Open(nil, nonce(s.prefix, s.i, false), seg, s.aad); e == nil {
				return ErrTruncated
			}
		}
		return ErrAuth
	}
	s.plain = plain
	s.i++
	if last {
		s.done = true
		s.in = s.in[:0]
		return nil
	}
	carry := s.in[s.seg+tagSize:]
	s.in = append(s.in[:0], carry...)
	return nil
}

func (s *Reader) Read(p []byte) (int, error) {
	for len(s.plain) == 0 {
		if s.err != nil {
			return 0, s.err
		}
		if s.done {
			return 0, io.EOF
		}
		if err := s.next(); err != nil {
			s.err = err
			return 0, err
		}
	}
	n := copy(p, s.plain)
	s.plain = s.plain[n:]
	return n, nil
}

// Seal encrypts all of src to dst.
func Seal(dst io.Writer, src io.Reader, key, bind []byte) error {
	w, err := NewWriter(dst, key, bind)
	if err != nil {
		return err
	}
	if _, err := io.Copy(w, src); err != nil {
		return err
	}
	return w.Close()
}

// Open decrypts all of a stream in memory: for small streams.
func Open(ct, key, bind []byte) ([]byte, error) {
	r, err := NewReader(bytes.NewReader(ct), key, bind)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}
