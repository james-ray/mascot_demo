package main

// MASCOT preprocessing (offline) phase:
//   1. base OTs for COPE (Endemic OT)
//   2. (optional) base OTs for IKNP
//   3. pairwise OT-based multiplication to produce Beaver triples c = a·b (plus ĉ = a·b̂ for sacrifice)
//   4. MACs on all values via COPE (SPDZ-style [[x]] = (x_i, m_i), Σm_i = α·Σx_i)
//   5. (optional) sacrifice to check that the triples are correct
//   6. MAC check

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"sync"
)

type Config struct {
	OT        string // "iknp" | "endemic"
	Sacrifice bool
	Triples   int
	Masks     int
	X, Y      uint64
	Cheat     string // "none" | "triple" | "mac"
	Verbose   bool
	Quiet     bool
}

type Share struct{ V, M Fe } // value share + MAC share

type Triple struct{ A, B, C Share }

type opened struct{ val, mac Fe }

type Party struct {
	id, n int
	cfg   Config
	net   *Net
	stats *Stats
	alpha Fe // share α_i of the global MAC key α (α = Σ α_i; nobody knows α)

	copeH []*copeHolder   // [peer] I hold Δ=α_i, the peer inputs
	copeI []*copeInputter // [peer] the peer holds α_j, I input
	iknpS []*iknpSender   // [peer] I am the extended-OT sender
	iknpR []*iknpReceiver // [peer] I am the extended-OT receiver

	pending       []opened // opened values waiting for the MAC check
	cheatNextOpen bool
}

func (p *Party) logf(format string, a ...any) {
	if p.cfg.Quiet {
		return
	}
	fmt.Printf("[P%d] %s\n", p.id, fmt.Sprintf(format, a...))
}

func (p *Party) vlogf(format string, a ...any) {
	if p.cfg.Verbose {
		p.logf(format, a...)
	}
}

func parallel(fs ...func() error) error {
	var wg sync.WaitGroup
	errs := make([]error, len(fs))
	for i, f := range fs {
		wg.Add(1)
		go func(i int, f func() error) {
			defer wg.Done()
			errs[i] = f()
		}(i, f)
	}
	wg.Wait()
	return errors.Join(errs...)
}

func (p *Party) peers() []int {
	var out []int
	for j := 0; j < p.n; j++ {
		if j != p.id {
			out = append(out, j)
		}
	}
	return out
}

// ---------------- Linear operations (local, no communication) ----------------

func (p *Party) sAdd(a, b Share) Share { return Share{a.V.Add(b.V), a.M.Add(b.M)} }
func (p *Party) sSub(a, b Share) Share { return Share{a.V.Sub(b.V), a.M.Sub(b.M)} }
func (p *Party) sMulC(a Share, c Fe) Share {
	return Share{a.V.Mul(c), a.M.Mul(c)}
}

// Add a public constant: only P0 changes its value share; every party adds α_i·c to its MAC share
func (p *Party) sAddC(a Share, c Fe) Share {
	v := a.V
	if p.id == 0 {
		v = v.Add(c)
	}
	return Share{v, a.M.Add(p.alpha.Mul(c))}
}

// ---------------- Open / coin toss / MAC check ----------------

// Open: broadcasts value shares (MAC shares stay private) and records them for the MAC check.
func (p *Party) Open(tag string, xs []Share) ([]Fe, error) {
	vals := make([]Fe, len(xs))
	for i := range xs {
		vals[i] = xs[i].V
	}
	if p.cheatNextOpen {
		p.cheatNextOpen = false
		vals[0] = vals[0].Add(1)
		p.logf("!!! CHEATING: adding 1 to my share while opening %s", tag)
	}
	all, err := p.net.Exchange("open/"+tag, EncodeFes(vals))
	if err != nil {
		return nil, err
	}
	sum := make([]Fe, len(xs))
	for j := range all {
		v := DecodeFes(all[j])
		if len(v) != len(xs) {
			return nil, fmt.Errorf("open: bad len from P%d", j)
		}
		for i := range v {
			sum[i] = sum[i].Add(v[i])
		}
	}
	for i := range xs {
		p.pending = append(p.pending, opened{sum[i], xs[i].M})
	}
	return sum, nil
}

// OpenTo: opens only to owner (the other parties send their value shares to owner)
func (p *Party) OpenTo(owner int, x Share, tag string) (Fe, error) {
	if p.id != owner {
		return 0, p.net.Send(owner, tag, EncodeFes([]Fe{x.V}))
	}
	sum := x.V
	for _, j := range p.peers() {
		b, err := p.net.Recv(j, tag)
		if err != nil {
			return 0, err
		}
		sum = sum.Add(DecodeFes(b)[0])
	}
	return sum, nil
}

// CoinToss: commit-then-open joint generation of a random seed
func (p *Party) CoinToss() ([32]byte, error) {
	var seed [32]byte
	rand.Read(seed[:])
	com := sha256.Sum256(append([]byte("coin"), seed[:]...))
	coms, err := p.net.Exchange("coin-com", com[:])
	if err != nil {
		return seed, err
	}
	seeds, err := p.net.Exchange("coin-open", seed[:])
	if err != nil {
		return seed, err
	}
	var out [32]byte
	for j := range seeds {
		c := sha256.Sum256(append([]byte("coin"), seeds[j]...))
		if string(c[:]) != string(coms[j]) {
			return out, fmt.Errorf("coin toss: P%d commitment mismatch", j)
		}
		for k := range out {
			out[k] ^= seeds[j][k]
		}
	}
	return out, nil
}

func prgFes(seed [32]byte, n int) []Fe {
	blk, _ := aes.NewCipher(seed[:16])
	buf := make([]byte, 8*n)
	cipher.NewCTR(blk, make([]byte, 16)).XORKeyStream(buf, buf)
	out := make([]Fe, n)
	for i := range out {
		out[i] = FeFromBytes(buf[8*i:])
	}
	return out
}

// MacCheck (SPDZ/MASCOT batched MAC check):
//
//	random coefficients χ_k, y = Σ χ_k·y_k, σ_i = Σ χ_k·m_{i,k} - α_i·y
//	every party commits to σ_i, then opens it; check Σσ_i = 0. α is not revealed.
func (p *Party) MacCheck() error {
	n := len(p.pending)
	if n == 0 {
		return nil
	}
	seed, err := p.CoinToss()
	if err != nil {
		return err
	}
	chi := prgFes(seed, n)
	var y, g Fe
	for k, o := range p.pending {
		y = y.Add(chi[k].Mul(o.val))
		g = g.Add(chi[k].Mul(o.mac))
	}
	sigma := g.Sub(p.alpha.Mul(y))
	msg := make([]byte, 8+16)
	copy(msg, EncodeFes([]Fe{sigma}))
	rand.Read(msg[8:])
	com := sha256.Sum256(msg)
	coms, err := p.net.Exchange("mc-com", com[:])
	if err != nil {
		return err
	}
	opens, err := p.net.Exchange("mc-open", msg)
	if err != nil {
		return err
	}
	var sum Fe
	for j := range opens {
		c := sha256.Sum256(opens[j])
		if string(c[:]) != string(coms[j]) {
			return fmt.Errorf("MAC check: P%d commitment mismatch", j)
		}
		sum = sum.Add(DecodeFes(opens[j][:8])[0])
	}
	p.pending = nil
	if sum != 0 {
		return fmt.Errorf("MAC CHECK FAILED (some of the %d opened values were tampered with, Σσ = %d ≠ 0) → abort", n, sum)
	}
	p.logf("MAC check passed: all %d opened values verified (Σσ_i = 0)", n)
	return nil
}

// ---------------- Authentication [[x]] (Π_Auth via COPE) ----------------

// Authenticate: each party inputs its own shares xs (same length for everyone) and gets MAC'd shares back.
// m_i = α_i·x_i + Σ_{j≠i} COPE(α_i, x_j) + Σ_{j≠i} COPE(α_j, x_i)
// Includes MASCOT's consistency check: authenticate one extra random value, open Σχ_k x_k + x_dummy and add it to the MAC check,
// which stops a malicious party from inputting inconsistent shares in its COPE runs with different peers.
func (p *Party) Authenticate(xs []Fe) ([]Share, error) {
	xs2 := append(append([]Fe{}, xs...), RandFe())
	n := len(xs2)
	macs := make([]Fe, n)
	for k := range xs2 {
		macs[k] = p.alpha.Mul(xs2[k])
	}
	var mu sync.Mutex
	add := func(v []Fe) {
		mu.Lock()
		for k := range v {
			macs[k] = macs[k].Add(v[k])
		}
		mu.Unlock()
	}
	var fs []func() error
	for _, j := range p.peers() {
		j := j
		fs = append(fs, func() error {
			q, err := p.copeHolderExtend(p.copeH[j], j, fmt.Sprintf("cope/%d>%d", p.id, j), n)
			if err == nil {
				add(q)
			}
			return err
		}, func() error {
			t, err := p.copeInputterExtend(p.copeI[j], j, fmt.Sprintf("cope/%d>%d", j, p.id), xs2)
			if err == nil {
				add(t)
			}
			return err
		})
	}
	if err := parallel(fs...); err != nil {
		return nil, err
	}
	seed, err := p.CoinToss()
	if err != nil {
		return nil, err
	}
	chi := prgFes(seed, n-1)
	chk := Share{xs2[n-1], macs[n-1]}
	for k := 0; k < n-1; k++ {
		chk = p.sAdd(chk, p.sMulC(Share{xs2[k], macs[k]}, chi[k]))
	}
	if _, err := p.Open("auth-check", []Share{chk}); err != nil {
		return nil, err
	}
	out := make([]Share, n-1)
	for k := range out {
		out[k] = Share{xs2[k], macs[k]}
	}
	return out, nil
}

// ---------------- OT multiplication (core of Beaver triple generation) ----------------

func (p *Party) rotSend(peer, n int) ([][2][32]byte, error) {
	tag := fmt.Sprintf("rot/%d>%d", p.id, peer)
	if p.cfg.OT == "iknp" {
		return p.iknpSend(p.iknpS[peer], peer, tag, n)
	}
	return p.EndemicSend(peer, tag, n)
}

func (p *Party) rotRecv(peer int, ch []bool) ([][32]byte, error) {
	tag := fmt.Sprintf("rot/%d>%d", peer, p.id)
	if p.cfg.OT == "iknp" {
		return p.iknpRecv(p.iknpR[peer], peer, tag, ch)
	}
	return p.EndemicRecv(peer, tag, ch)
}

// mulSender (holds b): one OT per bit of a; the sender's inputs are (t, t+b).
// t0,t1 are derived from a random OT, then the correction d = t1 - t0 - b is sent (8 bytes per OT per b value).
// Returns -Σ 2^l t0_l as an additive share of a·b. bs[v][k]: the k-th element of value group v (b or b̂).
func (p *Party) mulSender(peer int, bs [][]Fe) ([][]Fe, error) {
	nv, n := len(bs), len(bs[0])
	rot, err := p.rotSend(peer, n*KBits)
	if err != nil {
		return nil, err
	}
	d := make([]Fe, n*KBits*nv)
	sh := make([][]Fe, nv)
	for v := range sh {
		sh[v] = make([]Fe, n)
	}
	for k := 0; k < n; k++ {
		for l := 0; l < KBits; l++ {
			x := rot[k*KBits+l]
			for v := 0; v < nv; v++ {
				t0 := FeFromBytes(x[0][8*v:])
				t1 := FeFromBytes(x[1][8*v:])
				d[(k*KBits+l)*nv+v] = t1.Sub(t0).Sub(bs[v][k])
				sh[v][k] = sh[v][k].Sub(pow2[l].Mul(t0))
			}
		}
	}
	return sh, p.net.Send(peer, fmt.Sprintf("mul/%d>%d", p.id, peer), EncodeFes(d))
}

// mulReceiver (holds a): choice bits = the bits of a; gets t0 + a_l·b, which sums to Σ2^l t0_l + a·b
func (p *Party) mulReceiver(peer int, as []Fe, nv int) ([][]Fe, error) {
	n := len(as)
	ch := make([]bool, n*KBits)
	for k := range as {
		for l := 0; l < KBits; l++ {
			ch[k*KBits+l] = as[k].Bit(l)
		}
	}
	rot, err := p.rotRecv(peer, ch)
	if err != nil {
		return nil, err
	}
	msg, err := p.net.Recv(peer, fmt.Sprintf("mul/%d>%d", peer, p.id))
	if err != nil {
		return nil, err
	}
	d := DecodeFes(msg)
	if len(d) != n*KBits*nv {
		return nil, fmt.Errorf("mul: bad len")
	}
	sh := make([][]Fe, nv)
	for v := range sh {
		sh[v] = make([]Fe, n)
	}
	for k := 0; k < n; k++ {
		for l := 0; l < KBits; l++ {
			i := k*KBits + l
			for v := 0; v < nv; v++ {
				x := FeFromBytes(rot[i][8*v:])
				if ch[i] {
					x = x.Sub(d[i*nv+v])
				}
				sh[v][k] = sh[v][k].Add(pow2[l].Mul(x))
			}
		}
	}
	return sh, nil
}

// ---------------- Main preprocessing flow ----------------

func (p *Party) Preprocess() ([]Triple, []Share, error) {
	N, M := p.cfg.Triples, p.cfg.Masks
	st := p.stats

	err := st.Phase("1 setup: COPE base OT (Endemic)", func() error {
		var fs []func() error
		for _, j := range p.peers() {
			j := j
			fs = append(fs, func() (err error) {
				p.copeH[j], err = p.copeHolderSetup(j, fmt.Sprintf("copebase/%d>%d", p.id, j))
				return
			}, func() (err error) {
				p.copeI[j], err = p.copeInputterSetup(j, fmt.Sprintf("copebase/%d>%d", j, p.id))
				return
			})
		}
		return parallel(fs...)
	})
	if err != nil {
		return nil, nil, err
	}
	p.vlogf("COPE setup done: %d base OTs with each peer (choice bits = bits of α_i)", KBits)

	if p.cfg.OT == "iknp" {
		err = st.Phase("2 setup: IKNP base OT (Endemic)", func() error {
			var fs []func() error
			for _, j := range p.peers() {
				j := j
				fs = append(fs, func() (err error) {
					p.iknpS[j], err = p.iknpSenderSetup(j, fmt.Sprintf("iknpbase/%d>%d", p.id, j))
					return
				}, func() (err error) {
					p.iknpR[j], err = p.iknpReceiverSetup(j, fmt.Sprintf("iknpbase/%d>%d", j, p.id))
					return
				})
			}
			return parallel(fs...)
		})
		if err != nil {
			return nil, nil, err
		}
		p.vlogf("IKNP setup done: %d base OTs with each peer", Kappa)
	}

	nv := 1
	if p.cfg.Sacrifice {
		nv = 2
	}
	a, b := RandFes(N), RandFes(N)
	var bh []Fe
	c := make([]Fe, N)
	ch := make([]Fe, N)
	err = st.Phase(fmt.Sprintf("3 triple: OT-multiply (%s)", p.cfg.OT), func() error {
		if nv == 2 {
			bh = RandFes(N)
		}
		for k := 0; k < N; k++ {
			c[k] = a[k].Mul(b[k])
			if nv == 2 {
				ch[k] = a[k].Mul(bh[k])
			}
		}
		bs := [][]Fe{b}
		if nv == 2 {
			bs = append(bs, bh)
		}
		var mu sync.Mutex
		add := func(sh [][]Fe) {
			mu.Lock()
			for k := 0; k < N; k++ {
				c[k] = c[k].Add(sh[0][k])
				if nv == 2 {
					ch[k] = ch[k].Add(sh[1][k])
				}
			}
			mu.Unlock()
		}
		var fs []func() error
		for _, j := range p.peers() {
			j := j
			fs = append(fs, func() error {
				sh, err := p.mulReceiver(j, a, nv)
				if err == nil {
					add(sh)
				}
				return err
			}, func() error {
				sh, err := p.mulSender(j, bs)
				if err == nil {
					add(sh)
				}
				return err
			})
		}
		return parallel(fs...)
	})
	if err != nil {
		return nil, nil, err
	}
	p.logf("generated %d Beaver triples (not yet authenticated) c = a·b%s", N, map[bool]string{true: ", plus ĉ = a·b̂ for sacrifice", false: ""}[nv == 2])
	if p.cfg.Cheat == "triple" && p.id == 1 {
		c[0] = c[0].Add(1)
		p.logf("!!! CHEATING: adding 1 to my c share of triple #0 (c = a·b + 1, yet its MAC will still be \"correct\")")
	}

	vals := append(append(append([]Fe{}, a...), b...), c...)
	if nv == 2 {
		vals = append(append(vals, bh...), ch...)
	}
	vals = append(vals, RandFes(M)...) // random masks r (Π_Rand)
	var sh []Share
	err = st.Phase("4 authenticate: COPE MACs", func() (err error) {
		sh, err = p.Authenticate(vals)
		return
	})
	if err != nil {
		return nil, nil, err
	}
	p.logf("authenticated %d shares with COPE (%d triple components + %d random masks r)", len(vals), len(vals)-M, M)

	triples := make([]Triple, N)
	for k := 0; k < N; k++ {
		triples[k] = Triple{sh[k], sh[N+k], sh[2*N+k]}
	}
	masks := sh[len(sh)-M:]

	if p.cfg.Sacrifice {
		Bh, Ch := sh[3*N:4*N], sh[4*N:5*N]
		err = st.Phase("5 sacrifice: check triples", func() error {
			seed, err := p.CoinToss()
			if err != nil {
				return err
			}
			r := prgFes(seed, N)
			// ρ = r·b - b̂, opened
			rhoSh := make([]Share, N)
			for k := 0; k < N; k++ {
				rhoSh[k] = p.sSub(p.sMulC(triples[k].B, r[k]), Bh[k])
			}
			rho, err := p.Open("sac-rho", rhoSh)
			if err != nil {
				return err
			}
			// σ = r·c - ĉ - ρ·a, should be 0
			sig := make([]Share, N)
			for k := 0; k < N; k++ {
				sig[k] = p.sSub(p.sSub(p.sMulC(triples[k].C, r[k]), Ch[k]), p.sMulC(triples[k].A, rho[k]))
			}
			sv, err := p.Open("sac-sigma", sig)
			if err != nil {
				return err
			}
			var bad []string
			for k, s := range sv {
				if s != 0 {
					bad = append(bad, fmt.Sprintf("#%d", k))
				}
			}
			if len(bad) > 0 {
				return fmt.Errorf("SACRIFICE FAILED: triple(s) %s do not satisfy c = a·b → abort", strings.Join(bad, ","))
			}
			return nil
		})
		if err != nil {
			return nil, nil, err
		}
		p.logf("sacrifice passed: all %d triples satisfy r·c - ĉ - (r·b - b̂)·a = 0 (%d b̂/ĉ consumed)", N, N)
	}

	err = st.Phase("6 MAC check (preprocessing)", p.MacCheck)
	if err != nil {
		return nil, nil, err
	}
	return triples, masks, nil
}
