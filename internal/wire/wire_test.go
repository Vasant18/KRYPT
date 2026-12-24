package wire

import "testing"

func TestRoundTrip(t *testing.T) {
	var w Writer
	w.U8(1)
	w.U16(2)
	w.U32(3)
	w.U64(4)
	w.I64(-5)
	w.Bool(true)
	w.String("alice")
	w.Var(nil)
	w.Raw([]byte{9, 9})
	r := NewReader(w.Bytes())
	if r.U8() != 1 || r.U16() != 2 || r.U32() != 3 || r.U64() != 4 || r.I64() != -5 || !r.Bool() ||
		r.String(10) != "alice" || len(r.Var(10)) != 0 || string(r.Raw(2)) != "\x09\x09" {
		t.Fatal("values do not round trip")
	}
	if err := r.End(); err != nil {
		t.Fatal(err)
	}
}

func TestRefusals(t *testing.T) {
	cases := map[string]func(*Reader){
		"short":         func(r *Reader) { r.U64() },
		"bool 2":        func(r *Reader) { r.Bool() },
		"var too long":  func(r *Reader) { r.Var(1) },
		"bad utf-8":     func(r *Reader) { r.String(10) },
		"count too big": func(r *Reader) { r.Count(1) },
	}
	inputs := map[string][]byte{
		"short":         {1, 2},
		"bool 2":        {2},
		"var too long":  {0, 0, 0, 2, 1, 2},
		"bad utf-8":     {0, 0, 0, 1, 0xff},
		"count too big": {0, 0, 0, 2},
	}
	for name, f := range cases {
		r := NewReader(inputs[name])
		f(r)
		if r.End() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	r := NewReader([]byte{1, 2})
	r.U8()
	if r.End() == nil {
		t.Error("a trailing byte is accepted")
	}
}

// Whatever the input, the reader's operations never panic, and a reader that
// has failed stays failed.
func FuzzReader(f *testing.F) {
	var w Writer
	w.U8(1)
	w.String("x")
	w.Var([]byte{1, 2})
	w.U32(2)
	f.Add(w.Bytes(), uint8(0))
	f.Add([]byte{}, uint8(3))
	f.Fuzz(func(t *testing.T, in []byte, ops uint8) {
		r := NewReader(in)
		for i := uint8(0); i < ops%16; i++ {
			switch (ops >> 4) % 8 {
			case 0:
				r.U8()
			case 1:
				r.U32()
			case 2:
				r.U64()
			case 3:
				r.Var(64)
			case 4:
				r.String(64)
			case 5:
				r.Count(8)
			case 6:
				r.Bool()
			case 7:
				r.Raw(3)
			}
		}
		err := r.Err()
		r.U8()
		if err != nil && r.Err() == nil {
			t.Fatal("a failed reader recovered")
		}
		r.End()
	})
}
