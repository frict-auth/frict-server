package appattest

import (
	"errors"
	"fmt"
)

// The CBOR (RFC 8949) subset App Attest objects use: unsigned and negative
// integers, byte and text strings, arrays, and maps, all of definite length.
// Anything else, tags, floats and simple values included, is an error.

const (
	maxDepth   = 8
	maxEntries = 64 // per array or map: App Attest's hold a handful
)

type cborMap []cborPair

type cborPair struct{ key, value any }

// decodeCBOR decodes the one item at the start of b and returns it with
// the rest of b. Integers are int64 (a uint above math.MaxInt64 is an
// error), byte strings []byte, text strings string, arrays []any and maps
// cborMap in encoded order.
func decodeCBOR(b []byte) (any, []byte, error) { return decodeItem(b, 0) }

// decodeCBORAll decodes b, which must hold exactly one item.
func decodeCBORAll(b []byte) (any, error) {
	v, rest, err := decodeCBOR(b)
	if err != nil {
		return nil, err
	}
	if len(rest) != 0 {
		return nil, fmt.Errorf("cbor: %d bytes after the item", len(rest))
	}
	return v, nil
}

var errShort = errors.New("cbor: truncated")

func decodeItem(b []byte, depth int) (any, []byte, error) {
	if depth > maxDepth {
		return nil, nil, errors.New("cbor: nested too deep")
	}
	if len(b) == 0 {
		return nil, nil, errShort
	}
	major, info := b[0]>>5, b[0]&0x1f
	b = b[1:]
	var n uint64
	switch {
	case info < 24:
		n = uint64(info)
	case info <= 27:
		size := 1 << (info - 24)
		if len(b) < size {
			return nil, nil, errShort
		}
		for _, c := range b[:size] {
			n = n<<8 | uint64(c)
		}
		b = b[size:]
	default:
		return nil, nil, fmt.Errorf("cbor: additional info %d (indefinite length or reserved)", info)
	}
	switch major {
	case 0, 1:
		if n > 1<<63-1 {
			return nil, nil, errors.New("cbor: integer out of range")
		}
		if major == 1 {
			return -1 - int64(n), b, nil
		}
		return int64(n), b, nil
	case 2, 3:
		if uint64(len(b)) < n {
			return nil, nil, errShort
		}
		s := b[:n:n]
		if major == 3 {
			return string(s), b[n:], nil
		}
		return s, b[n:], nil
	case 4:
		if n > maxEntries {
			return nil, nil, fmt.Errorf("cbor: array of %d items", n)
		}
		items := make([]any, 0, n)
		for range n {
			var v any
			var err error
			if v, b, err = decodeItem(b, depth+1); err != nil {
				return nil, nil, err
			}
			items = append(items, v)
		}
		return items, b, nil
	case 5:
		if n > maxEntries {
			return nil, nil, fmt.Errorf("cbor: map of %d entries", n)
		}
		m := make(cborMap, 0, n)
		for range n {
			var k, v any
			var err error
			if k, b, err = decodeItem(b, depth+1); err != nil {
				return nil, nil, err
			}
			switch k.(type) {
			case int64, string:
			default:
				return nil, nil, fmt.Errorf("cbor: map key of type %T", k)
			}
			if _, dup := m.get(k); dup {
				return nil, nil, fmt.Errorf("cbor: duplicate map key %v", k)
			}
			if v, b, err = decodeItem(b, depth+1); err != nil {
				return nil, nil, err
			}
			m = append(m, cborPair{k, v})
		}
		return m, b, nil
	}
	return nil, nil, fmt.Errorf("cbor: major type %d is not supported", major)
}

func (m cborMap) get(key any) (any, bool) {
	for _, p := range m {
		if p.key == key {
			return p.value, true
		}
	}
	return nil, false
}

// bytesAt is m[key] as a byte string.
func (m cborMap) bytesAt(key string) ([]byte, error) {
	v, ok := m.get(key)
	if !ok {
		return nil, fmt.Errorf("no %q", key)
	}
	b, ok := v.([]byte)
	if !ok {
		return nil, fmt.Errorf("%q is %T, want a byte string", key, v)
	}
	return b, nil
}
