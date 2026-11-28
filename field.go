package main

// Finite field F_p, p = 2^61 - 1 (Mersenne prime).
// Real MASCOT uses a ~128-bit field to get 2^-128 MAC security;
// this demo uses 61 bits for fast uint64 arithmetic, so the MAC forgery probability is about 2^-61.

import (
	"crypto/rand"
	"encoding/binary"
	"math/bits"
)

const (
	P     uint64 = (1 << 61) - 1
	KBits        = 61 // log2(p), i.e. the number of OTs per element in COPE / OT multiplication
)

type Fe uint64

func reduce(x uint64) Fe {
	x = (x & P) + (x >> 61)
	if x >= P {
		x -= P
	}
	return Fe(x)
}

func (a Fe) Add(b Fe) Fe {
	s := uint64(a) + uint64(b)
	if s >= P {
		s -= P
	}
	return Fe(s)
}

func (a Fe) Sub(b Fe) Fe {
	if a >= b {
		return a - b
	}
	return Fe(uint64(a) + P - uint64(b))
}

func (a Fe) Neg() Fe { return Fe(0).Sub(a) }

func (a Fe) Mul(b Fe) Fe {
	hi, lo := bits.Mul64(uint64(a), uint64(b))
	// x = hi*2^64 + lo  (< 2^122); x mod (2^61-1) = (x & P) + (x >> 61)
	low := lo & P
	high := (lo >> 61) | (hi << 3)
	return reduce(low + high)
}

func (a Fe) Bit(i int) bool { return (uint64(a)>>uint(i))&1 == 1 }

// pow2[l] = 2^l mod p
var pow2 [KBits]Fe

func init() {
	for l := 0; l < KBits; l++ {
		pow2[l] = Fe(uint64(1) << uint(l))
	}
}

func FeFromBytes(b []byte) Fe {
	v := binary.LittleEndian.Uint64(b) & P
	if v == P {
		v = 0
	}
	return Fe(v)
}

func RandFe() Fe {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return FeFromBytes(b[:])
}

func RandFes(n int) []Fe {
	buf := make([]byte, 8*n)
	if _, err := rand.Read(buf); err != nil {
		panic(err)
	}
	out := make([]Fe, n)
	for i := range out {
		out[i] = FeFromBytes(buf[8*i:])
	}
	return out
}

func EncodeFes(v []Fe) []byte {
	b := make([]byte, 8*len(v))
	for i, x := range v {
		binary.LittleEndian.PutUint64(b[8*i:], uint64(x))
	}
	return b
}

func DecodeFes(b []byte) []Fe {
	v := make([]Fe, len(b)/8)
	for i := range v {
		v[i] = Fe(binary.LittleEndian.Uint64(b[8*i:]) % P)
	}
	return v
}
