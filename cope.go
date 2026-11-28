package main

// COPE -- Correlated Oblivious Product Evaluation (the core of MAC generation in MASCOT)
//
// For a pair of parties (A = holder of its global MAC key share Δ=α_A, B = the party inputting x):
// Initialize: k=61 base OTs, A is the receiver with choice bits = the binary digits Δ_l of Δ; B gets (k_l^0,k_l^1), A gets k_l^{Δ_l}
// Extend(x):
//   B: t_l^b = PRF(k_l^b, ctr), sends u_l = t_l^0 - t_l^1 + x (61 field elements per x)
//   A: q_l = t_l^{Δ_l} + Δ_l·u_l = t_l^0 + Δ_l·x
//   A outputs q = Σ 2^l q_l = t + Δ·x, B outputs -t, where t = Σ 2^l t_l^0
// Hence q + (-t) = Δ·x, i.e. the two parties hold additive shares of Δ·x.

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"fmt"
)

type copeHolder struct {
	delta Fe
	prf   [KBits]cipher.Block
	ctr   uint64
}

type copeInputter struct {
	prf0, prf1 [KBits]cipher.Block
	ctr        uint64
}

func newBlock(key []byte) cipher.Block {
	b, err := aes.NewCipher(key[:16])
	if err != nil {
		panic(err)
	}
	return b
}

func prfFe(b cipher.Block, ctr uint64) Fe {
	var in, out [16]byte
	binary.LittleEndian.PutUint64(in[:], ctr)
	b.Encrypt(out[:], in[:])
	return FeFromBytes(out[:])
}

func (p *Party) copeHolderSetup(peer int, tag string) (*copeHolder, error) {
	ch := make([]bool, KBits)
	for l := range ch {
		ch[l] = p.alpha.Bit(l)
	}
	keys, err := p.EndemicRecv(peer, tag, ch)
	if err != nil {
		return nil, err
	}
	h := &copeHolder{delta: p.alpha}
	for l := range keys {
		h.prf[l] = newBlock(keys[l][:])
	}
	return h, nil
}

func (p *Party) copeInputterSetup(peer int, tag string) (*copeInputter, error) {
	keys, err := p.EndemicSend(peer, tag, KBits)
	if err != nil {
		return nil, err
	}
	c := &copeInputter{}
	for l := range keys {
		c.prf0[l] = newBlock(keys[l][0][:])
		c.prf1[l] = newBlock(keys[l][1][:])
	}
	return c, nil
}

// Δ holder: gets n values q_k such that q_k + (the peer's output) = Δ·x_k
func (p *Party) copeHolderExtend(h *copeHolder, peer int, tag string, n int) ([]Fe, error) {
	msg, err := p.net.Recv(peer, tag)
	if err != nil {
		return nil, err
	}
	u := DecodeFes(msg)
	if len(u) != n*KBits {
		return nil, fmt.Errorf("cope: bad len")
	}
	out := make([]Fe, n)
	for k := 0; k < n; k++ {
		var q Fe
		for l := 0; l < KBits; l++ {
			ql := prfFe(h.prf[l], h.ctr)
			if h.delta.Bit(l) {
				ql = ql.Add(u[k*KBits+l])
			}
			q = q.Add(pow2[l].Mul(ql))
		}
		h.ctr++
		out[k] = q
	}
	return out, nil
}

// Inputter: inputs xs, gets -t_k
func (p *Party) copeInputterExtend(c *copeInputter, peer int, tag string, xs []Fe) ([]Fe, error) {
	u := make([]Fe, len(xs)*KBits)
	out := make([]Fe, len(xs))
	for k, x := range xs {
		var t Fe
		for l := 0; l < KBits; l++ {
			t0 := prfFe(c.prf0[l], c.ctr)
			t1 := prfFe(c.prf1[l], c.ctr)
			u[k*KBits+l] = t0.Sub(t1).Add(x)
			t = t.Add(pow2[l].Mul(t0))
		}
		c.ctr++
		out[k] = t.Neg()
	}
	if err := p.net.Send(peer, tag, EncodeFes(u)); err != nil {
		return nil, err
	}
	return out, nil
}
