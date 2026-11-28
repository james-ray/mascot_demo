package main

// Online phase:
//   Input: take a preprocessed random [[r]], open r privately to the input owner, who broadcasts ε = x - r; [[x]] = [[r]] + ε
//   Circuit (two layers):
//        x ──┬──[×]── L ─┐
//        y ──┘           ├──[×]── out = (x·y)·(x+y)
//        x ──┬──[+]── S ─┘
//        y ──┘
//   Multiplication uses Beaver triples: open ε=x-a, δ=y-b, then z = c + ε·b + δ·a + ε·δ
//   Finally, MAC-check all opened values; the output is accepted only if the check passes.

import (
	"crypto/sha256"
	"fmt"
)

func (p *Party) Beaver(tag string, xs, ys []Share, ts []Triple) ([]Share, error) {
	n := len(xs)
	op := make([]Share, 0, 2*n)
	for k := 0; k < n; k++ {
		op = append(op, p.sSub(xs[k], ts[k].A), p.sSub(ys[k], ts[k].B))
	}
	v, err := p.Open(tag, op)
	if err != nil {
		return nil, err
	}
	out := make([]Share, n)
	for k := 0; k < n; k++ {
		e, d := v[2*k], v[2*k+1]
		z := p.sAdd(ts[k].C, p.sMulC(ts[k].B, e))
		z = p.sAdd(z, p.sMulC(ts[k].A, d))
		out[k] = p.sAddC(z, e.Mul(d))
		p.vlogf("Beaver[%s]: opened ε = x-a = %d, δ = y-b = %d", tag, e, d)
	}
	return out, nil
}

func (p *Party) Online(triples []Triple, masks []Share) (Fe, error) {
	st := p.stats
	var X, Y Share
	err := st.Phase("7 online: input (x - r)", func() error {
		// 1) Private opening of the random r: r_x only to P0, r_y only to P1
		rx, err := p.OpenTo(0, masks[0], "in/mask0")
		if err != nil {
			return err
		}
		ry, err := p.OpenTo(1, masks[1], "in/mask1")
		if err != nil {
			return err
		}
		// 2) Input owners broadcast ε = x - r
		var ex, ey Fe
		bcast := func(owner int, tag string, val Fe) (Fe, error) {
			if p.id == owner {
				for _, j := range p.peers() {
					if err := p.net.Send(j, tag, EncodeFes([]Fe{val})); err != nil {
						return 0, err
					}
				}
				return val, nil
			}
			b, err := p.net.Recv(owner, tag)
			if err != nil {
				return 0, err
			}
			return DecodeFes(b)[0], nil
		}
		if p.id == 0 {
			ex = Fe(p.cfg.X % P).Sub(rx)
			p.logf("recovered random r_x = %d (only I know it), broadcasting ε_x = x - r_x = %d", rx, ex)
		}
		if p.id == 1 {
			ey = Fe(p.cfg.Y % P).Sub(ry)
			p.logf("recovered random r_y = %d (only I know it), broadcasting ε_y = y - r_y = %d", ry, ey)
		}
		if ex, err = bcast(0, "in/eps0", ex); err != nil {
			return err
		}
		if ey, err = bcast(1, "in/eps1", ey); err != nil {
			return err
		}
		// 3) Broadcast consistency check (stops an input owner from sending different ε to different parties)
		h := sha256.Sum256(EncodeFes([]Fe{ex, ey}))
		hs, err := p.net.Exchange("in/echo", h[:])
		if err != nil {
			return err
		}
		for j := range hs {
			if string(hs[j]) != string(h[:]) {
				return fmt.Errorf("broadcast inconsistency with P%d → abort", j)
			}
		}
		// 4) [[x]] = [[r_x]] + ε_x
		X = p.sAddC(masks[0], ex)
		Y = p.sAddC(masks[1], ey)
		p.vlogf("got [[x]] share (x_%d=%d, mac=%d) and [[y]] share (y_%d=%d, mac=%d)", p.id, X.V, X.M, p.id, Y.V, Y.M)
		return nil
	})
	if err != nil {
		return 0, err
	}

	var out Fe
	err = st.Phase("8 online: evaluate circuit", func() error {
		// Layer 1: left = x·y (Beaver triple #0), right = x+y (local addition)
		if p.cfg.Cheat == "mac" && p.id == 2 {
			p.cheatNextOpen = true
		}
		L, err := p.Beaver("layer1-mul", []Share{X}, []Share{Y}, triples[0:1])
		if err != nil {
			return err
		}
		S := p.sAdd(X, Y)
		p.logf("layer 1 done: [[L]] = [[x]]·[[y]] (triple #0), [[S]] = [[x]]+[[y]] (local)")
		// Layer 2: out = L·S (Beaver triple #1)
		O, err := p.Beaver("layer2-mul", L, []Share{S}, triples[1:2])
		if err != nil {
			return err
		}
		p.logf("layer 2 done: [[out]] = [[L]]·[[S]] (triple #1)")
		v, err := p.Open("output", O)
		if err != nil {
			return err
		}
		out = v[0]
		p.logf("opened output (not yet confirmed): out = %d", out)
		return nil
	})
	if err != nil {
		return 0, err
	}

	if err := st.Phase("9 online: MAC check", p.MacCheck); err != nil {
		return 0, err
	}
	return out, nil
}
