package stream

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"testing"
	"testing/cryptotest"
	"testing/iotest"

	"github.com/Vasant18/krypt/internal/golden"
)

var key = bytes.Repeat([]byte{7}, 32)

func small(t *testing.T, n int) {
	t.Helper()
	old := segmentSize
	segmentSize = n
	t.Cleanup(func() { segmentSize = old })
}

func seal(t *testing.T, plain []byte, bind string) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := Seal(&buf, bytes.NewReader(plain), key, []byte(bind)); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestRoundTripAroundSegmentEdges(t *testing.T) {
	small(t, 64)
	for _, n := range []int{0, 1, 63, 64, 65, 127, 128, 129, 191, 192, 193, 640} {
		plain := make([]byte, n)
		rand.Read(plain)
		ct := seal(t, plain, "b")
		got, err := Open(ct, key, []byte("b"))
		if err != nil || !bytes.Equal(got, plain) {
			t.Fatalf("%d bytes: round trip failed: %v", n, err)
		}
		// The reader must also work when its source hands out one byte at a time.
		r, _ := NewReader(iotest.OneByteReader(bytes.NewReader(ct)), key, []byte("b"))
		got, err = io.ReadAll(iotest.OneByteReader(r))
		if err != nil || !bytes.Equal(got, plain) {
			t.Fatalf("%d bytes: one-byte reads failed: %v", n, err)
		}
	}
}

func TestEncryptedSize(t *testing.T) {
	for _, n := range []int{0, 1, SegmentSize - 1, SegmentSize, SegmentSize + 1, 3 * SegmentSize, 3*SegmentSize + 5} {
		plain := make([]byte, n)
		if got := len(seal(t, plain, "b")); int64(got) != EncryptedSize(int64(n)) {
			t.Errorf("%d bytes: stream is %d, EncryptedSize says %d", n, got, EncryptedSize(int64(n)))
		}
	}
}

func TestWritesInPiecesMatchOneWrite(t *testing.T) {
	small(t, 50)
	plain := make([]byte, 333)
	rand.Read(plain)
	var buf bytes.Buffer
	w, _ := NewWriter(&buf, key, []byte("b"))
	for i := 0; i < len(plain); i += 7 {
		w.Write(plain[i:min(i+7, len(plain))])
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if got, err := Open(buf.Bytes(), key, []byte("b")); err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("pieces did not round trip: %v", err)
	}
	if _, err := w.Write([]byte("x")); err == nil {
		t.Error("a write after Close is accepted")
	}
}

// Every byte flipped, anywhere, is refused, and no plaintext is handed out
// from a segment that does not open.
func TestEveryChangedByteIsRefused(t *testing.T) {
	small(t, 32)
	plain := bytes.Repeat([]byte("secret!!"), 20)
	ct := seal(t, plain, "b")
	for i := range ct {
		bad := bytes.Clone(ct)
		bad[i] ^= 0x01
		if got, err := Open(bad, key, []byte("b")); err == nil {
			t.Fatalf("byte %d of %d changed and the stream opens (%d bytes out)", i, len(ct), len(got))
		}
	}
}

func segLen() int { return segmentSize + tagSize }

func TestSegmentsReorderedDroppedRepeated(t *testing.T) {
	small(t, 32)
	plain := make([]byte, 32*4+5)
	rand.Read(plain)
	ct := seal(t, plain, "b")
	head, body := ct[:HeaderSize], ct[HeaderSize:]
	seg := func(i int) []byte { return body[i*segLen() : (i+1)*segLen()] }
	last := body[4*segLen():] // the closing segment: 5 bytes and a tag
	join := func(parts ...[]byte) []byte { return bytes.Join(append([][]byte{head}, parts...), nil) }
	cases := map[string][]byte{
		"swap 1 and 2":      join(seg(0), seg(2), seg(1), seg(3), last),
		"drop 1":            join(seg(0), seg(2), seg(3), last),
		"repeat 1":          join(seg(0), seg(1), seg(1), seg(2), seg(3), last),
		"cut the closer":    join(seg(0), seg(1), seg(2), seg(3)),
		"cut after seg 0":   join(seg(0)),
		"header only":       head,
		"closer first":      join(last, seg(0), seg(1), seg(2), seg(3)),
		"second closer":     join(seg(0), seg(1), seg(2), seg(3), last, last),
		"extra byte":        append(bytes.Clone(ct), 0),
		"tag cut by a byte": ct[:len(ct)-1],
	}
	for name, bad := range cases {
		if got, err := Open(bad, key, []byte("b")); err == nil {
			t.Errorf("%s: opens (%d bytes)", name, len(got))
		}
	}
}

func TestCutOffAtASegmentBoundaryIsSaidToBeTruncated(t *testing.T) {
	small(t, 32)
	ct := seal(t, make([]byte, 32*3+5), "b")
	_, err := Open(ct[:HeaderSize+2*segLen()], key, []byte("b"))
	if !errors.Is(err, ErrTruncated) {
		t.Fatalf("got %v, want ErrTruncated", err)
	}
	_, err = Open(ct[:HeaderSize], key, []byte("b"))
	if !errors.Is(err, ErrTruncated) {
		t.Fatalf("a stream with no segment: got %v, want ErrTruncated", err)
	}
	_, err = Open(ct[:3], key, []byte("b"))
	if !errors.Is(err, ErrTruncated) {
		t.Fatalf("a cut header: got %v, want ErrTruncated", err)
	}
}

func TestWrongKeyWrongBindingWrongVersion(t *testing.T) {
	ct := seal(t, []byte("hello"), "backup 1 file a")
	if _, err := Open(ct, bytes.Repeat([]byte{8}, 32), []byte("backup 1 file a")); !errors.Is(err, ErrAuth) {
		t.Errorf("wrong key: %v", err)
	}
	if _, err := Open(ct, key, []byte("backup 1 file b")); !errors.Is(err, ErrAuth) {
		t.Errorf("another file's binding: %v", err)
	}
	if _, err := Open(ct, key, nil); !errors.Is(err, ErrAuth) {
		t.Errorf("no binding: %v", err)
	}
	bad := bytes.Clone(ct)
	bad[0] = 2
	if _, err := Open(bad, key, []byte("backup 1 file a")); err == nil {
		t.Error("an unknown version opens")
	}
	if _, err := NewWriter(io.Discard, make([]byte, 16), nil); err == nil {
		t.Error("a 16-byte key is accepted")
	}
}

func TestTwoStreamsOfTheSameDataDiffer(t *testing.T) {
	a, b := seal(t, []byte("same"), "x"), seal(t, []byte("same"), "x")
	if bytes.Equal(a, b) {
		t.Fatal("identical plaintext encrypts to identical bytes")
	}
}

type failAfter struct{ n int }

func (f *failAfter) Write(p []byte) (int, error) {
	if f.n -= len(p); f.n < 0 {
		return 0, errors.New("disk full")
	}
	return len(p), nil
}

func TestWriteErrorsAreReported(t *testing.T) {
	small(t, 16)
	err := Seal(&failAfter{40}, bytes.NewReader(make([]byte, 200)), key, nil)
	if err == nil {
		t.Fatal("a failing writer is not reported")
	}
}

func TestGolden(t *testing.T) {
	cryptotest.SetGlobalRandom(t, 1)
	small(t, 32)
	plain := bytes.Repeat([]byte("krypt "), 20)
	var buf bytes.Buffer
	if err := Seal(&buf, bytes.NewReader(plain), key, []byte("golden")); err != nil {
		t.Fatal(err)
	}
	golden.Check(t, "stream of 120 bytes in 32 byte segments", buf.Bytes(), "9c84aec7d1a9a776a3c3990d8ecbd7a5811352adf6d317bac517194a08b36d2d")
}

func FuzzOpen(f *testing.F) {
	old := segmentSize
	segmentSize = 16
	f.Cleanup(func() { segmentSize = old })
	good := func() []byte {
		var b bytes.Buffer
		Seal(&b, bytes.NewReader([]byte("fuzz seed data, a few segments")), key, []byte("b"))
		return b.Bytes()
	}()
	f.Add(good)
	f.Add(good[:HeaderSize])
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, in []byte) {
		got, err := Open(in, key, []byte("b"))
		if err != nil {
			return
		}
		// Whatever opens must be what Seal produces for it, byte for byte
		// after a fresh round trip.
		var b bytes.Buffer
		Seal(&b, bytes.NewReader(got), key, []byte("b"))
		if again, err := Open(b.Bytes(), key, []byte("b")); err != nil || !bytes.Equal(again, got) {
			t.Fatalf("a stream that opens does not round trip: %v", err)
		}
	})
}

func BenchmarkSeal(b *testing.B) {
	plain := make([]byte, 16<<20)
	b.SetBytes(int64(len(plain)))
	for b.Loop() {
		Seal(io.Discard, bytes.NewReader(plain), key, nil)
	}
}

func BenchmarkOpen(b *testing.B) {
	plain := make([]byte, 16<<20)
	var buf bytes.Buffer
	Seal(&buf, bytes.NewReader(plain), key, nil)
	ct := buf.Bytes()
	b.SetBytes(int64(len(plain)))
	for b.Loop() {
		r, _ := NewReader(bytes.NewReader(ct), key, nil)
		io.Copy(io.Discard, r)
	}
}
