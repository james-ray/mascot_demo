package main

// IKNP OT extension (Ishai–Kilian–Nissim–Petrank 2003)
//
// One-time setup: κ=128 base OTs (Endemic OT), with roles reversed:
//   the extended-OT sender S acts as base-OT receiver, with random choice bits s∈{0,1}^κ;
//   the extended-OT receiver R acts as base-OT sender and gets seeds (k_i^0, k_i^1).
// Extending m OTs (R's choice vector r∈{0,1}^m):
//   R: t_i = G(k_i^0), u_i = t_i ⊕ G(k_i^1) ⊕ r       -- sends u (κ·m bits)
//   S: q_i = G(k_i^{s_i}) ⊕ s_i·u_i = t_i ⊕ s_i·r
//   after transposing into rows: q_j = t_j ⊕ r_j·s
//   S outputs (H(j,q_j), H(j,q_j⊕s)); R outputs H(j,t_j) = the r_j-th of them
// After that, each OT needs only symmetric crypto + 16 bytes of communication, no public-key operations.
//
// Note: IKNP is semi-honest secure; the MASCOT paper uses KOS15 (IKNP + a cheap correlation check).

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
)

const Kappa = 128

type iknpSender struct {
	s       [Kappa / 8]byte
	streams [Kappa]cipher.Stream
	idx     uint64
}

type iknpReceiver struct {
	s0, s1 [Kappa]cipher.Stream
	idx    uint64
}

func newStream(key []byte) cipher.Stream {
	blk, err := aes.NewCipher(key[:16])
	if err != nil {
		panic(err)
	}
	return cipher.NewCTR(blk, make([]byte, 16))
}

func bitOf(b []byte, i int) bool { return (b[i>>3]>>(uint(i)&7))&1 == 1 }

// Setup for the IKNP extended-OT sender (= base-OT receiver)
func (p *Party) iknpSenderSetup(peer int, tag string) (*iknpSender, error) {
	st := &iknpSender{}
	rand.Read(st.s[:])
	ch := make([]bool, Kappa)
	for i := range ch {
		ch[i] = bitOf(st.s[:], i)
	}
	keys, err := p.EndemicRecv(peer, tag, ch)
	if err != nil {
		return nil, err
	}
	for i := range keys {
		st.streams[i] = newStream(keys[i][:])
	}
	return st, nil
}

// Setup for the IKNP extended-OT receiver (= base-OT sender)
func (p *Party) iknpReceiverSetup(peer int, tag string) (*iknpReceiver, error) {
	keys, err := p.EndemicSend(peer, tag, Kappa)
	if err != nil {
		return nil, err
	}
	st := &iknpReceiver{}
	for i := range keys {
		st.s0[i] = newStream(keys[i][0][:])
		st.s1[i] = newStream(keys[i][1][:])
	}
	return st, nil
}

func rowHash(idx uint64, row []byte) [32]byte {
	h := sha256.New()
	h.Write(binary.LittleEndian.AppendUint64(nil, idx))
	h.Write(row)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// transpose: κ columns (m bits each) -> m rows (κ bits = 16 bytes each)
func transpose(cols [][]byte, m int) [][Kappa / 8]byte {
	rows := make([][Kappa / 8]byte, m)
	for i := 0; i < Kappa; i++ {
		col := cols[i]
		bi, mask := i>>3, byte(1)<<(uint(i)&7)
		for j := 0; j < m; j++ {
			if (col[j>>3]>>(uint(j)&7))&1 == 1 {
				rows[j][bi] |= mask
			}
		}
	}
	return rows
}

// Extend (sender side): returns m pairs of random OT messages
func (p *Party) iknpSend(st *iknpSender, peer int, tag string, m int) ([][2][32]byte, error) {
	nb := (m + 7) / 8
	u, err := p.net.Recv(peer, tag)
	if err != nil {
		return nil, err
	}
	if len(u) != Kappa*nb {
		return nil, fmt.Errorf("iknp: bad u len")
	}
	cols := make([][]byte, Kappa)
	for i := 0; i < Kappa; i++ {
		q := make([]byte, nb)
		st.streams[i].XORKeyStream(q, q)
		if bitOf(st.s[:], i) {
			ui := u[i*nb : (i+1)*nb]
			for k := range q {
				q[k] ^= ui[k]
			}
		}
		cols[i] = q
	}
	rows := transpose(cols, m)
	out := make([][2][32]byte, m)
	for j := 0; j < m; j++ {
		out[j][0] = rowHash(st.idx, rows[j][:])
		var x [Kappa / 8]byte
		for k := range x {
			x[k] = rows[j][k] ^ st.s[k]
		}
		out[j][1] = rowHash(st.idx, x[:])
		st.idx++
	}
	p.stats.extOT.Add(int64(m))
	return out, nil
}

// Extend (receiver side)
func (p *Party) iknpRecv(st *iknpReceiver, peer int, tag string, choices []bool) ([][32]byte, error) {
	m := len(choices)
	nb := (m + 7) / 8
	r := make([]byte, nb)
	for j, c := range choices {
		if c {
			r[j>>3] |= 1 << (uint(j) & 7)
		}
	}
	cols := make([][]byte, Kappa)
	u := make([]byte, Kappa*nb)
	for i := 0; i < Kappa; i++ {
		t := make([]byte, nb)
		st.s0[i].XORKeyStream(t, t)
		g1 := make([]byte, nb)
		st.s1[i].XORKeyStream(g1, g1)
		ui := u[i*nb : (i+1)*nb]
		for k := range t {
			ui[k] = t[k] ^ g1[k] ^ r[k]
		}
		cols[i] = t
	}
	if err := p.net.Send(peer, tag, u); err != nil {
		return nil, err
	}
	rows := transpose(cols, m)
	out := make([][32]byte, m)
	for j := 0; j < m; j++ {
		out[j] = rowHash(st.idx, rows[j][:])
		st.idx++
	}
	return out, nil
}
