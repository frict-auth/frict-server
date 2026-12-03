package appattest

import (
	"encoding/hex"
	"reflect"
	"strings"
	"testing"
)

func TestDecodeCBOR(t *testing.T) {
	for _, c := range []struct {
		hex  string
		want any
	}{
		// RFC 8949 Appendix A examples.
		{"00", int64(0)},
		{"17", int64(23)},
		{"1818", int64(24)},
		{"1903e8", int64(1000)},
		{"1a000f4240", int64(1000000)},
		{"1b000000e8d4a51000", int64(1000000000000)},
		{"20", int64(-1)},
		{"3903e7", int64(-1000)},
		{"40", []byte{}},
		{"4401020304", []byte{1, 2, 3, 4}},
		{"60", ""},
		{"6449455446", "IETF"},
		{"80", []any{}},
		{"83010203", []any{int64(1), int64(2), int64(3)}},
		{"8301820203820405", []any{int64(1), []any{int64(2), int64(3)}, []any{int64(4), int64(5)}}},
		{"a0", cborMap{}},
		{"a201020304", cborMap{{int64(1), int64(2)}, {int64(3), int64(4)}}},
		{"a26161016162820203", cborMap{{"a", int64(1)}, {"b", []any{int64(2), int64(3)}}}},
	} {
		b, _ := hex.DecodeString(c.hex)
		got, err := decodeCBORAll(b)
		if err != nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %#v, %v; want %#v", c.hex, got, err, c.want)
		}
	}
}

func TestDecodeCBORRejects(t *testing.T) {
	for _, c := range []struct{ name, hex string }{
		{"empty", ""},
		{"truncated length", "19"},
		{"truncated bytes", "4401"},
		{"truncated array", "8301"},
		{"trailing bytes", "0000"},
		{"uint above int64", "1bffffffffffffffff"},
		{"indefinite bytes", "5f42010243030405ff"},
		{"indefinite array", "9f01ff"},
		{"reserved info", "1c"},
		{"tag", "c11a514b67b0"},
		{"float", "f93c00"},
		{"true", "f5"},
		{"array key", "a1800000"},
		{"bytes key", "a1400000"},
		{"duplicate key", "a201000100"},
		{"array count beyond input", "9a7fffffff"},
		{"map count beyond input", "a5"},
		{"array too large", "9841" + strings.Repeat("00", 65)},
		{"map too large", "b8ff"},
		{"nested too deep", "818181818181818181818100"},
	} {
		b, _ := hex.DecodeString(c.hex)
		if v, err := decodeCBORAll(b); err == nil {
			t.Errorf("%s: decoded %#v, want an error", c.name, v)
		}
	}
}
