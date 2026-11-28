package main

// Endemic OT (Masny–Rindal, CCS 2019) -- 1-out-of-2 random OT based on DDH over P-256.
//
//   Sender S                                   Receiver R (choice bit c)
//   s <- Z_q, A = s·G      ------ A ------>
//                                              a <- Z_q, B = a·G
//                                              r_{1-c} <- random point
//                                              r_c = B - H(r_{1-c})
//                          <--- (r_0,r_1) ---
//   P_j = r_j + H(r_{1-j})
//   k_j = KDF(s·P_j)                           k_c = KDF(a·A)
//
// Since P_c = B, s·P_c = s·a·G = a·A. R does not know the discrete log of the other point P_{1-c}.
// Per OT: R does 2 scalar mults, S does 2 (plus 1 per batch); communication is 2 compressed points = 66 bytes.

import (
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math/big"
)

var curve = elliptic.P256()

const ptLen = 33

type point struct{ x, y *big.Int }

func randScalar() []byte {
	var b [40]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	k := new(big.Int).SetBytes(b[:])
	k.Mod(k, curve.Params().N)
	return k.FillBytes(make([]byte, 32))
}

func encPt(p point) []byte { return elliptic.MarshalCompressed(curve, p.x, p.y) }

func decPt(b []byte) (point, error) {
	x, y := elliptic.UnmarshalCompressed(curve, b)
	if x == nil {
		return point{}, fmt.Errorf("invalid point")
	}
	return point{x, y}, nil
}

// try-and-increment hash-to-curve (demo only, not constant time)
func hashToPoint(dom string, data []byte) point {
	for ctr := uint32(0); ; ctr++ {
		h := sha256.New()
		h.Write([]byte(dom))
		h.Write(binary.LittleEndian.AppendUint32(nil, ctr))
		h.Write(data)
		buf := append([]byte{2}, h.Sum(nil)...)
		if x, y := elliptic.UnmarshalCompressed(curve, buf); x != nil {
			return point{x, y}
		}
	}
}

func ptAdd(a, b point) point { x, y := curve.Add(a.x, a.y, b.x, b.y); return point{x, y} }
func ptNeg(a point) point    { return point{a.x, new(big.Int).Sub(curve.Params().P, a.y)} }

func otKDF(i int, j byte, k point) [32]byte {
	h := sha256.New()
	h.Write([]byte("endemic-kdf"))
	h.Write(binary.LittleEndian.AppendUint64(nil, uint64(i)))
	h.Write([]byte{j})
	h.Write(encPt(k))
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// EndemicSend: runs n random OTs as the OT sender and returns the (k0,k1) pairs.
func (p *Party) EndemicSend(peer int, tag string, n int) ([][2][32]byte, error) {
	s := randScalar()
	ax, ay := curve.ScalarBaseMult(s)
	p.stats.ecMul.Add(1)
	if err := p.net.Send(peer, tag, encPt(point{ax, ay})); err != nil {
		return nil, err
	}
	msg, err := p.net.Recv(peer, tag)
	if err != nil {
		return nil, err
	}
	if len(msg) != n*2*ptLen {
		return nil, fmt.Errorf("endemic: bad msg len")
	}
	out := make([][2][32]byte, n)
	for i := 0; i < n; i++ {
		r0b := msg[(2*i)*ptLen : (2*i+1)*ptLen]
		r1b := msg[(2*i+1)*ptLen : (2*i+2)*ptLen]
		r0, err := decPt(r0b)
		if err != nil {
			return nil, err
		}
		r1, err := decPt(r1b)
		if err != nil {
			return nil, err
		}
		P0 := ptAdd(r0, hashToPoint("H", r1b))
		P1 := ptAdd(r1, hashToPoint("H", r0b))
		k0x, k0y := curve.ScalarMult(P0.x, P0.y, s)
		k1x, k1y := curve.ScalarMult(P1.x, P1.y, s)
		out[i][0] = otKDF(i, 0, point{k0x, k0y})
		out[i][1] = otKDF(i, 1, point{k1x, k1y})
	}
	p.stats.ecMul.Add(int64(2 * n))
	p.stats.pkOT.Add(int64(n))
	return out, nil
}

// EndemicRecv: runs as the OT receiver and gets k_{c} for each choice bit.
func (p *Party) EndemicRecv(peer int, tag string, choices []bool) ([][32]byte, error) {
	n := len(choices)
	as := make([][]byte, n)
	msg := make([]byte, 0, n*2*ptLen)
	for i, c := range choices {
		as[i] = randScalar()
		bx, by := curve.ScalarBaseMult(as[i])
		seed := make([]byte, 32)
		rand.Read(seed)
		rOther := hashToPoint("R", seed) // random group element
		rOtherB := encPt(rOther)
		rc := ptAdd(point{bx, by}, ptNeg(hashToPoint("H", rOtherB)))
		if c {
			msg = append(msg, rOtherB...)
			msg = append(msg, encPt(rc)...)
		} else {
			msg = append(msg, encPt(rc)...)
			msg = append(msg, rOtherB...)
		}
	}
	p.stats.ecMul.Add(int64(n))
	if err := p.net.Send(peer, tag, msg); err != nil {
		return nil, err
	}
	ab, err := p.net.Recv(peer, tag)
	if err != nil {
		return nil, err
	}
	A, err := decPt(ab)
	if err != nil {
		return nil, err
	}
	out := make([][32]byte, n)
	for i, c := range choices {
		kx, ky := curve.ScalarMult(A.x, A.y, as[i])
		var cb byte
		if c {
			cb = 1
		}
		out[i] = otKDF(i, cb, point{kx, ky})
	}
	p.stats.ecMul.Add(int64(n))
	return out, nil
}
