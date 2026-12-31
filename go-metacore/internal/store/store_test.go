package store

import (
	"math"
	"testing"
)

func TestFormatVector(t *testing.T) {
	cases := []struct {
		in   []float32
		want string
	}{
		{[]float32{1, 2.5, -3}, "[1,2.5,-3]"},
		{[]float32{0.1}, "[0.1]"},
		{nil, "[]"},
	}
	for _, tc := range cases {
		if got := FormatVector(tc.in); got != tc.want {
			t.Errorf("FormatVector(%v) = %q, want %q", tc.in, got, tc.want)
		}
	}
	// Special float values survive round-trips as pgvector literals.
	if got := FormatVector([]float32{float32(math.MaxFloat32)}); got != "[3.4028235e+38]" {
		t.Errorf("unexpected literal for max float32: %q", got)
	}
}

func TestDecodeHeaders(t *testing.T) {
	if decodeHeaders(nil) != nil {
		t.Error("nil headers must stay nil")
	}
	if decodeHeaders([]byte("{}")) != nil {
		t.Error("empty JSON object must decode to nil")
	}
	h := decodeHeaders([]byte(`{"X-A": "1", "X-B": "two"}`))
	if h == nil || h["X-A"] != "1" || h["X-B"] != "two" {
		t.Errorf("unexpected headers: %v", h)
	}
	if decodeHeaders([]byte("not json")) != nil {
		t.Error("invalid JSON must fail closed to nil")
	}
}
